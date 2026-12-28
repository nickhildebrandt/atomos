// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's keys: one table of what each does, the keys it takes,
//! where they act, and the section and title the shortcuts dialog shows it
//! under (GNOME Text Editor 51.0's `src/shortcuts-dialog.ui` and the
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
use atomos_desktop_vocabulary::acts;
use atomos_desktop_vocabulary::key::Key;

use crate::messages::shortcuts as title;

/// The page's class, which binds the page's own keys.
pub const PAGE: &str = "page";

/// The editing view's class, which binds the view's own keys.
pub const VIEW: &str = "view";

/// How many keys the table holds.
const ROWS: usize = 53;

/// Every key of the Text Editor, in the order of the shortcuts dialog: its
/// general rows first, so that they join the kit's in one section. A
/// common act's row is named and keyed as the desktop's vocabulary names
/// and keys the act (R23.9).
pub const TABLE: [Shortcut; ROWS] = [
    Shortcut::action(
        translation::SECTION_GENERAL,
        title::WRAP,
        "settings.wrap-text",
        &[Key::named("w").alt()],
    ),
    Shortcut::action(
        translation::SECTION_GENERAL,
        title::FULLSCREEN,
        "win.toggle-fullscreen",
        acts::FULLSCREEN.keys,
    ),
    Shortcut::action(
        title::WINDOWS,
        title::NEW_WINDOW,
        "app.new-window",
        acts::NEW_WINDOW.keys,
    ),
    Shortcut::focused(title::WINDOWS, title::NEXT_TAB, acts::NEXT_TAB.keys),
    Shortcut::focused(title::WINDOWS, title::PREVIOUS_TAB, acts::PREVIOUS_TAB.keys),
    Shortcut::focused(
        title::WINDOWS,
        title::TAB_BY_NUMBER,
        &[Key::named("1").alt()],
    ),
    Shortcut::focused(
        title::WINDOWS,
        title::REORDER_AFTER,
        &[Key::named("Page_Down").control().shift()],
    ),
    Shortcut::focused(
        title::WINDOWS,
        title::REORDER_BEFORE,
        &[Key::named("Page_Up").control().shift()],
    ),
    Shortcut::action(
        title::WINDOWS,
        title::REOPEN_CLOSED_TAB,
        "win.undo-close-page",
        acts::REOPEN_CLOSED_TAB.keys,
    ),
    Shortcut::action(
        title::ZOOM,
        title::ZOOM_IN,
        "page.zoom-in",
        acts::ZOOM_IN.keys,
    ),
    Shortcut::action(
        title::ZOOM,
        title::ZOOM_OUT,
        "page.zoom-out",
        acts::ZOOM_OUT.keys,
    ),
    Shortcut::action(
        title::ZOOM,
        title::RESET_ZOOM,
        "page.zoom-one",
        acts::RESET_ZOOM.keys,
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::NEW_TAB,
        "session.new-draft",
        acts::NEW_TAB.keys,
    ),
    Shortcut::action(title::DOCUMENTS, title::OPEN, "win.open", acts::OPEN.keys),
    Shortcut::action(
        title::DOCUMENTS,
        title::OPEN_FOLDER,
        "win.open-folder",
        &[Key::named("o").control().shift()],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::FOLDER_PANE,
        "win.toggle-folder",
        &[Key::named("F9")],
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::FIND_DOCUMENT,
        "win.focus-search",
        &[Key::named("k").control()],
    ),
    Shortcut::action(title::DOCUMENTS, title::SAVE, "page.save", acts::SAVE.keys),
    Shortcut::action(
        title::DOCUMENTS,
        title::SAVE_AS,
        "page.save-as",
        acts::SAVE_AS.keys,
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::PRINT,
        "page.print",
        acts::PRINT.keys,
    ),
    Shortcut::action(
        title::DOCUMENTS,
        title::PROPERTIES,
        "win.toggle-properties",
        acts::PROPERTIES.keys,
    ),
    Shortcut::focused(title::CLIPBOARD, title::COPY, acts::COPY.keys),
    Shortcut::focused(title::CLIPBOARD, title::CUT, acts::CUT.keys),
    Shortcut::focused(title::CLIPBOARD, title::PASTE, acts::PASTE.keys),
    Shortcut::action(
        title::CLIPBOARD,
        title::COPY_ALL,
        "page.copy-all",
        &[Key::named("c").control().shift()],
    ),
    Shortcut::bound(
        title::CLIPBOARD,
        title::DUPLICATE_LINES,
        VIEW,
        "buffer.duplicate-line",
        &[
            Key::named("d").control().shift(),
            Key::named("d").control().alt(),
        ],
    ),
    Shortcut::focused(title::UNDO_REDO, title::UNDO, acts::UNDO.keys),
    Shortcut::focused(title::UNDO_REDO, title::REDO, acts::REDO.keys),
    Shortcut::focused(title::EDITING, title::INSERT_EMOJI, acts::INSERT_EMOJI.keys),
    Shortcut::action(
        title::EDITING,
        title::FIND,
        "page.begin-search",
        acts::FIND.keys,
    ),
    Shortcut::action(
        title::EDITING,
        title::FIND_AND_REPLACE,
        "page.begin-replace",
        acts::FIND_AND_REPLACE.keys,
    ),
    Shortcut::bound(
        title::EDITING,
        title::NEXT_MATCH,
        VIEW,
        "search.move-next(false)",
        &[Key::named("g").control()],
    ),
    Shortcut::bound(
        title::EDITING,
        title::PREVIOUS_MATCH,
        VIEW,
        "search.move-previous(false)",
        &[Key::named("g").control().shift()],
    ),
    Shortcut::bound(
        title::EDITING,
        title::CLOSE_SEARCH,
        PAGE,
        "search.hide",
        &[Key::named("Escape")],
    ),
    Shortcut::focused(
        title::EDITING,
        title::INCREMENT,
        &[Key::named("a").control().alt()],
    ),
    Shortcut::focused(
        title::EDITING,
        title::DECREMENT,
        &[Key::named("x").control().shift()],
    ),
    Shortcut::focused(title::EDITING, title::OVERWRITE, &[Key::named("Insert")]),
    Shortcut::focused(title::EDITING, title::CARET, &[Key::named("F7")]),
    Shortcut::focused(title::SELECTIONS, title::SELECT_ALL, acts::SELECT_ALL.keys),
    Shortcut::focused(
        title::SELECTIONS,
        title::SELECT_NONE,
        acts::SELECT_NONE.keys,
    ),
    Shortcut::bound(
        title::SELECTIONS,
        title::SELECT_LINE,
        VIEW,
        "buffer.select-line",
        &[Key::named("l").control().shift()],
    ),
    Shortcut::focused(
        title::MOVEMENTS,
        title::DOCUMENT_START,
        &[Key::named("Home").control()],
    ),
    Shortcut::focused(
        title::MOVEMENTS,
        title::DOCUMENT_END,
        &[Key::named("End").control()],
    ),
    Shortcut::focused(
        title::MOVEMENTS,
        title::PARAGRAPH_START,
        &[Key::named("Up").control()],
    ),
    Shortcut::focused(
        title::MOVEMENTS,
        title::PARAGRAPH_END,
        &[Key::named("Down").control()],
    ),
    Shortcut::focused(title::MOVEMENTS, title::LINES_UP, &[Key::named("Up").alt()]),
    Shortcut::focused(
        title::MOVEMENTS,
        title::LINES_DOWN,
        &[Key::named("Down").alt()],
    ),
    Shortcut::bound(
        title::MOVEMENTS,
        title::GO_TO_LINE,
        PAGE,
        "page.show-goto-line",
        &[Key::named("i").control()],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_WORD_START,
        &[Key::named("BackSpace").control()],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_WORD_END,
        &[Key::named("Delete").control()],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_PARAGRAPH_START,
        &[Key::named("BackSpace").control().shift()],
    ),
    Shortcut::focused(
        title::DELETION,
        title::DELETE_PARAGRAPH_END,
        &[Key::named("Delete").control().shift()],
    ),
    Shortcut::bound(
        title::DELETION,
        title::DELETE_LINE,
        VIEW,
        "buffer.delete-line",
        &[Key::named("d").control()],
    ),
];

/// The search entry's keys, each a detailed action of the search bar and
/// its keys (upstream's bindings of `EditorSearchEntry`): they act before
/// the text box sees them, as upstream's capture-phase controller for Up
/// and Down; Enter alone is the text box's, which activates
/// `search.activate`. The shortcuts dialog lists them as Next Match and
/// Previous Match.
pub const SEARCH_ENTRY: [(&str, &[Key]); 4] = [
    (
        "search.move-next(false)",
        &[
            Key::named("g").control(),
            Key::named("Down"),
            Key::named("KP_Down"),
        ],
    ),
    (
        "search.move-previous(false)",
        &[
            Key::named("g").control().shift(),
            Key::named("Up"),
            Key::named("KP_Up"),
            Key::named("Return").shift(),
            Key::named("KP_Enter").shift(),
        ],
    ),
    (
        "search.move-next(true)",
        &[
            Key::named("Return").control(),
            Key::named("KP_Enter").control(),
        ],
    ),
    (
        "search.move-previous(true)",
        &[
            Key::named("Return").control().shift(),
            Key::named("KP_Enter").control().shift(),
        ],
    ),
];

/// The search bar's own key: Escape returns the cursor to where the search
/// began and closes the bar (the dialog's Close Search).
pub const SEARCH_BAR: [(&str, &[Key]); 1] = [("search.cancel", &[Key::named("Escape")])];

/// The shortcuts of a key table: each key a trigger of its action, with the
/// action's target as the shortcut's arguments. A key or a name GTK does
/// not read is left out, as the table test holds every one readable.
pub fn shortcuts(
    table: impl IntoIterator<Item = (&'static str, &'static [Key])>,
) -> Vec<gtk::Shortcut> {
    let mut shortcuts = Vec::new();
    for (detailed, keys) in table {
        let Ok((name, target)) = gio::Action::parse_detailed_name(detailed) else {
            continue;
        };
        for key in keys {
            let Some((keyval, modifiers)) = gtk::accelerator_parse(key.to_string()) else {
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
        .filter_map(|written| gtk::accelerator_parse(written.to_string()))
        .any(|(written, held)| written.to_lower() == key.to_lower() && held == modifiers)
}

/// The first key of the row titled `title`, as GTK names it in the user's
/// language (`Ctrl+T`): what a hint that names a key says, read from the
/// table rather than written into the hint. Empty where no row has the
/// title or GTK cannot name its key.
#[must_use]
pub fn key_label(title: Label) -> String {
    TABLE
        .iter()
        .filter(|row| row.title == title)
        .filter_map(|row| row.keys.first())
        .find_map(|key| gtk::accelerator_parse(key.to_string()))
        .map_or_default(|(key, modifiers)| gtk::accelerator_get_label(key, modifiers).to_string())
}

/// The detailed action and keys of the rows the class `widget` binds
/// ([`PAGE`], [`VIEW`]), for the class to bind them.
pub fn rows(widget: &'static str) -> impl Iterator<Item = (&'static str, &'static [Key])> {
    TABLE
        .iter()
        .filter_map(move |row| match (row.scope, row.action) {
            (Scope::Widget(binder), Some(action)) if binder == widget => Some((action, row.keys)),
            _ => None,
        })
}
