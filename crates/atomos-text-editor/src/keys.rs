// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's keys: one table of what each does, the keys it takes,
//! where they act, and the section and title the shortcuts dialog shows it
//! under (GNOME Text Editor 51.0's `src/shortcuts-dialog.ui` and the
//! bindings of `src/editor-window.c`, `src/editor-page.c` and
//! `src/editor-source-view.c`). The keys are set from it and the shortcuts
//! dialog is built from it, so that neither can name a key the other does
//! not (the rulebook, R7.3): the kit sets the application's keys and builds
//! the dialog from [`PROGRAM_TABLE`], the table in the kit's type, and the
//! page and the editing view bind theirs from [`rows`]. It lists every
//! common key the kit gives, with the kit's key (R23.9): F1 opens the
//! manual through the kit's `app.help`, which upstream's dialog did not
//! list, and Ctrl+, the kit's `app.preferences`.
//!
//! A key acts in one of three ways:
//!
//! - [`Scope::Application`]: an accelerator of the application, for an
//!   action of the window or the application, which acts wherever the
//!   focus is in the window;
//! - [`Scope::Page`] and [`Scope::View`]: a binding of the page's or the
//!   editing view's class, which acts only while the focus is inside it, so
//!   that `Escape` and `Ctrl+D` never reach past the document -- the
//!   editor's own keys, and Vim's, come first there;
//! - [`Scope::Built`]: a key GtkSourceView or GTK binds itself, which the
//!   dialog shows as it is written.

use atomos_desktop_kit::shortcuts;
use atomos_gettext::Message;

use crate::messages::shortcuts as title;
use Scope::{Application, Built, Page, View};

/// Where a key acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// An accelerator of the application.
    Application,
    /// A binding of the page's class.
    Page,
    /// A binding of the editing view's class.
    View,
    /// A key GTK or GtkSourceView binds itself.
    Built,
}

/// One key of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them:
    /// `page.save`, `page.change(1)`.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax; the first is the one the
    /// dialog shows.
    pub keys: &'static [&'static str],
    /// Where they act.
    pub scope: Scope,
    /// The section of the shortcuts dialog.
    pub section: Message,
    /// What the dialog says it does.
    pub title: Message,
}

/// A row of the table.
const fn row(
    section: Message,
    title: Message,
    scope: Scope,
    action: Option<&'static str>,
    keys: &'static [&'static str],
) -> Shortcut {
    Shortcut {
        action,
        keys,
        scope,
        section,
        title,
    }
}

/// How many keys the table holds.
const ROWS: usize = 61;

/// Every key of the Text Editor, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; ROWS] = [
    row(
        title::WINDOWS,
        title::NEW_WINDOW,
        Application,
        Some("app.new-window"),
        &["<Control>n"],
    ),
    row(
        title::WINDOWS,
        title::MOVE_TO_NEW_WINDOW,
        Application,
        Some("page.move-to-new-window"),
        &["<Shift><Control>n"],
    ),
    row(
        title::WINDOWS,
        title::NEXT_TAB,
        Built,
        None,
        &["<Control>Page_Down"],
    ),
    row(
        title::WINDOWS,
        title::PREVIOUS_TAB,
        Built,
        None,
        &["<Control>Page_Up"],
    ),
    row(
        title::WINDOWS,
        title::TAB_BY_NUMBER,
        Built,
        None,
        &["<Alt>1"],
    ),
    row(
        title::WINDOWS,
        title::REORDER_AFTER,
        Built,
        None,
        &["<Shift><Control>Page_Down"],
    ),
    row(
        title::WINDOWS,
        title::REORDER_BEFORE,
        Built,
        None,
        &["<Shift><Control>Page_Up"],
    ),
    row(
        title::WINDOWS,
        title::RESTORE_CLOSED_TAB,
        Application,
        Some("win.undo-close-page"),
        &["<Shift><Control>t"],
    ),
    row(
        title::ZOOM,
        title::ZOOM_IN,
        Application,
        Some("page.zoom-in"),
        &["<Control>plus", "<Control>equal", "<Control>KP_Add"],
    ),
    row(
        title::ZOOM,
        title::ZOOM_OUT,
        Application,
        Some("page.zoom-out"),
        &["<Control>minus", "<Control>KP_Subtract"],
    ),
    row(
        title::ZOOM,
        title::RESET_ZOOM,
        Application,
        Some("page.zoom-one"),
        &["<Control>0", "<Control>KP_0"],
    ),
    row(
        title::DOCUMENTS,
        title::NEW_DOCUMENT,
        Application,
        Some("session.new-draft"),
        &["<Control>t"],
    ),
    row(
        title::DOCUMENTS,
        title::BROWSE,
        Application,
        Some("win.open"),
        &["<Control>o"],
    ),
    row(
        title::DOCUMENTS,
        title::BROWSE_FOLDER,
        Application,
        Some("win.open-folder"),
        &["<Shift><Control>o"],
    ),
    row(
        title::DOCUMENTS,
        title::FOLDER_PANE,
        Application,
        Some("win.toggle-folder"),
        &["F9"],
    ),
    row(
        title::DOCUMENTS,
        title::FIND_DOCUMENT,
        Application,
        Some("win.focus-search"),
        &["<Control>k"],
    ),
    row(
        title::DOCUMENTS,
        title::SAVE,
        Application,
        Some("page.save"),
        &["<Control>s"],
    ),
    row(
        title::DOCUMENTS,
        title::SAVE_AS,
        Application,
        Some("page.save-as"),
        &["<Shift><Control>s"],
    ),
    row(
        title::DOCUMENTS,
        title::PRINT,
        Application,
        Some("page.print"),
        &["<Control>p"],
    ),
    row(
        title::DOCUMENTS,
        title::FIND_REPLACE,
        Application,
        Some("page.begin-search"),
        &["<Control>f"],
    ),
    row(
        title::DOCUMENTS,
        title::CLOSE_DOCUMENT,
        Application,
        Some("win.close-page-or-window"),
        &["<Control>w"],
    ),
    row(
        title::DOCUMENTS,
        title::PROPERTIES,
        Application,
        Some("win.toggle-properties"),
        &["<Alt>Return"],
    ),
    row(title::CLIPBOARD, title::COPY, Built, None, &["<Control>c"]),
    row(title::CLIPBOARD, title::CUT, Built, None, &["<Control>x"]),
    row(title::CLIPBOARD, title::PASTE, Built, None, &["<Control>v"]),
    row(
        title::CLIPBOARD,
        title::COPY_ALL,
        Application,
        Some("page.copy-all"),
        &["<Shift><Control>c"],
    ),
    row(
        title::CLIPBOARD,
        title::DUPLICATE_LINES,
        View,
        Some("buffer.duplicate-line"),
        &["<Shift><Control>d", "<Control><Alt>d"],
    ),
    row(title::UNDO_REDO, title::UNDO, Built, None, &["<Control>z"]),
    row(
        title::UNDO_REDO,
        title::REDO,
        Built,
        None,
        &["<Shift><Control>z"],
    ),
    row(
        title::EDITING,
        title::EMOJI,
        Built,
        None,
        &["<Control>period"],
    ),
    row(
        title::EDITING,
        title::SEARCH,
        Application,
        Some("page.begin-search"),
        &["<Control>f"],
    ),
    row(
        title::EDITING,
        title::REPLACE,
        Application,
        Some("page.begin-replace"),
        &["<Control>h"],
    ),
    row(
        title::EDITING,
        title::NEXT_MATCH,
        View,
        Some("search.move-next(false)"),
        &["<Control>g"],
    ),
    row(
        title::EDITING,
        title::PREVIOUS_MATCH,
        View,
        Some("search.move-previous(false)"),
        &["<Shift><Control>g"],
    ),
    row(
        title::EDITING,
        title::CLOSE_SEARCH,
        Page,
        Some("search.hide"),
        &["Escape"],
    ),
    row(
        title::EDITING,
        title::INCREMENT,
        Built,
        None,
        &["<Shift><Control>a"],
    ),
    row(
        title::EDITING,
        title::DECREMENT,
        Built,
        None,
        &["<Shift><Control>x"],
    ),
    row(title::EDITING, title::OVERWRITE, Built, None, &["Insert"]),
    row(title::EDITING, title::CARET, Built, None, &["F7"]),
    row(
        title::SELECTIONS,
        title::SELECT_ALL,
        Built,
        None,
        &["<Control>a"],
    ),
    row(
        title::SELECTIONS,
        title::SELECT_LINE,
        View,
        Some("buffer.select-line"),
        &["<Control>l"],
    ),
    row(
        title::MOVEMENTS,
        title::DOCUMENT_START,
        Built,
        None,
        &["<Control>Home"],
    ),
    row(
        title::MOVEMENTS,
        title::DOCUMENT_END,
        Built,
        None,
        &["<Control>End"],
    ),
    row(
        title::MOVEMENTS,
        title::PARAGRAPH_START,
        Built,
        None,
        &["<Control>Up"],
    ),
    row(
        title::MOVEMENTS,
        title::PARAGRAPH_END,
        Built,
        None,
        &["<Control>Down"],
    ),
    row(title::MOVEMENTS, title::LINES_UP, Built, None, &["<Alt>Up"]),
    row(
        title::MOVEMENTS,
        title::LINES_DOWN,
        Built,
        None,
        &["<Alt>Down"],
    ),
    row(
        title::MOVEMENTS,
        title::GO_TO_LINE,
        Page,
        Some("page.show-goto-line"),
        &["<Control>i"],
    ),
    row(
        title::DELETION,
        title::DELETE_WORD_START,
        Built,
        None,
        &["<Control>BackSpace"],
    ),
    row(
        title::DELETION,
        title::DELETE_WORD_END,
        Built,
        None,
        &["<Control>Delete"],
    ),
    row(
        title::DELETION,
        title::DELETE_PARAGRAPH_START,
        Built,
        None,
        &["<Shift><Control>BackSpace"],
    ),
    row(
        title::DELETION,
        title::DELETE_PARAGRAPH_END,
        Built,
        None,
        &["<Shift><Control>Delete"],
    ),
    row(
        title::DELETION,
        title::DELETE_LINE,
        View,
        Some("buffer.delete-line"),
        &["<Control>d"],
    ),
    row(
        title::GENERAL,
        title::PREFERENCES,
        Application,
        Some("app.preferences"),
        &["<Control>comma"],
    ),
    row(
        title::GENERAL,
        title::HELP,
        Application,
        Some("app.help"),
        &["F1"],
    ),
    row(
        title::GENERAL,
        title::SHORTCUTS,
        Application,
        Some("app.shortcuts"),
        &["<Control>question"],
    ),
    row(
        title::GENERAL,
        atomos_desktop_kit::translation::COMMANDS,
        Application,
        Some("app.commands"),
        &[atomos_desktop_kit::commands::KEY],
    ),
    row(
        title::GENERAL,
        title::WRAP,
        Application,
        Some("settings.wrap-text"),
        &["<Alt>w"],
    ),
    row(
        title::GENERAL,
        title::FULLSCREEN,
        Application,
        Some("win.toggle-fullscreen"),
        &["F11"],
    ),
    row(
        title::GENERAL,
        title::MAIN_MENU,
        Application,
        Some("win.show-primary-menu"),
        &["F10"],
    ),
    row(
        title::GENERAL,
        title::QUIT,
        Application,
        Some("app.quit"),
        &["<Control>q"],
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
pub fn is_key_of(title: Message, key: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> bool {
    TABLE
        .iter()
        .filter(|row| row.title == title)
        .flat_map(|row| row.keys)
        .filter_map(|written| gtk::accelerator_parse(*written))
        .any(|(written, held)| written.to_lower() == key.to_lower() && held == modifiers)
}

/// The detailed action and keys of `scope`'s rows that carry an action, for
/// a class to bind or the application to set.
pub fn rows(scope: Scope) -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    TABLE.iter().filter_map(move |row| match row.action {
        Some(action) if row.scope == scope => Some((action, row.keys)),
        _ => None,
    })
}

/// The table in the kit's type, which the program gives the kit: a row of
/// the application names its action, whose keys the kit sets and the
/// dialog shows as the application has them; any other row names none, so
/// that the kit sets no key the page, the editing view or GTK binds, and
/// the dialog shows its first key as it is written.
pub const PROGRAM_TABLE: [shortcuts::Shortcut; ROWS] = program_table();

/// [`PROGRAM_TABLE`], made of [`TABLE`].
const fn program_table() -> [shortcuts::Shortcut; ROWS] {
    let mut table = [shortcuts::Shortcut {
        action: None,
        keys: &[],
        section: title::GENERAL,
        title: title::GENERAL,
    }; ROWS];
    let mut index = 0;
    while index < ROWS {
        let row = TABLE[index];
        table[index] = shortcuts::Shortcut {
            action: match row.scope {
                Scope::Application => row.action,
                Scope::Page | Scope::View | Scope::Built => None,
            },
            keys: row.keys,
            section: row.section,
            title: row.title,
        };
        index += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::{PROGRAM_TABLE, Page, Scope, TABLE, program_table, row, title};

    /// A row carries what it is given.
    #[test]
    fn a_row_holds_its_parts() {
        let made = row(
            title::DOCUMENTS,
            title::SAVE,
            Page,
            Some("page.save"),
            &["<Control>s"],
        );
        assert_eq!(made.section, title::DOCUMENTS);
        assert_eq!(made.title, title::SAVE);
        assert_eq!(made.scope, Page);
        assert_eq!(made.action, Some("page.save"));
        assert_eq!(made.keys, &["<Control>s"]);
    }

    /// The kit's table is the table: a row of the application names its
    /// action, any other row none, each with its keys, section and title.
    /// Made here as the program's constant is, at run time, where the
    /// constant is made by the compiler.
    #[test]
    fn the_kits_table_names_the_actions_of_the_application_alone() {
        let made = program_table();
        assert_eq!(made.len(), PROGRAM_TABLE.len());
        for ((row, given), constant) in TABLE.iter().zip(made).zip(PROGRAM_TABLE) {
            assert_eq!(given.action, constant.action);
            assert_eq!(given.keys, constant.keys);
            let action = (row.scope == Scope::Application)
                .then_some(row.action)
                .flatten();
            assert_eq!(given.action, action, "{:?}", row.title);
            assert_eq!(given.keys, row.keys);
            assert_eq!(given.section, row.section);
            assert_eq!(given.title, row.title);
        }
        assert!(
            TABLE
                .iter()
                .any(|row| row.scope != Scope::Application && row.action.is_some()),
            "a row bound by the page or the view names its action in the table"
        );
    }
}
