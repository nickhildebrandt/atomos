// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME Text
//! Editor 51.0 wrote it (`src/*.c`, `src/shortcuts-dialog.ui`) or as the
//! port adds it, and the one way a message is translated: looked up in the
//! program's domain, then filled.
//!
//! A message is the desktop's one [`Message`] (CONTRIBUTING §5d rule 28):
//! its context, its identifier and its plural form, so that the program's
//! messages and the kit's are looked up, listed and held to the translation
//! template alike. The messages of the interface definitions are in
//! `data/ui/`. The model holds no message: it answers in values, and the
//! program words them here.
//!
//! Every placeholder is upstream's `printf` style (`%s`, `%u`), which
//! [`atomos_gettext::filled`] fills, the desktop's one way; a message with a
//! placeholder says to its translator what the placeholder stands for
//! ([`note`]).

use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-text-editor";

/// The program's name.
pub const TEXT_EDITOR: Message = Message::new("Text Editor");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("View and edit text files");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Message = Message::new("A_bout Text Editor");

/// The option `--ignore-session`.
pub const OPTION_IGNORE_SESSION: Message = Message::new("Do not restore session at startup");
/// The option `--new-window`.
pub const OPTION_NEW_WINDOW: Message = Message::new("Open provided files in a new window");
/// The option `--standalone`.
pub const OPTION_STANDALONE: Message =
    Message::new("Run a new instance of Text Editor (implies --ignore-session)");
/// The option `--version`.
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");
/// What the command line takes beside its options.
pub const OPTION_FILES: Message = Message::new("[FILES\u{2026}]");
/// Standard input named twice on the command line.
pub const STANDARD_INPUT_TWICE: Message =
    Message::new("Standard input was requested multiple times. Ignoring request.");

/// The title of a document that has neither a file nor a first line.
pub const NEW_DOCUMENT: Message = Message::new("New Document");
/// The subtitle of a document without a file.
pub const DRAFT: Message = Message::new("Draft");
/// The subtitle of a document opened as the administrator, `%s` its
/// folder.
pub const ADMINISTRATOR: Message = Message::new("%s (Administrator)");
/// The window's title, `%s` the document's title and then its folder.
pub const WINDOW_TITLE: Message = Message::new("%s (%s) - Text Editor");
/// The reason the session is held from ending.
pub const UNSAVED_DOCUMENTS: Message = Message::new("There are unsaved documents");
/// The title of a draft in the recent documents, `%s` its title.
pub const DRAFT_TITLED: Message = Message::new("Draft: %s");
/// The title of a file in the recent documents, `%s` its name.
pub const FILE_TITLED: Message = Message::new("File: %s");
/// A document that has a name to be saved under, `%s` the name.
pub const NEW_FILE: Message = Message::new("%s (new)");

/// The position of the cursor, `%u` its line and then its column.
pub const POSITION: Message = Message::new("Ln %u, Col %u");

/// A save that failed.
pub const SAVE_FAILED: Message = Message::new("Failed to save document");
/// Closing an alert.
pub const CLOSE: Message = Message::new("_Close");
/// Keeping what is open.
pub const CANCEL: Message = Message::new("_Cancel");
/// Saving.
pub const SAVE: Message = Message::new("_Save");
/// Discarding.
pub const DISCARD: Message = Message::new("_Discard");
/// Discarding every document.
pub const DISCARD_ALL: Message = Message::new("_Discard All");
/// The question before closing documents that are not saved.
pub const SAVE_CHANGES: Message = Message::new("Save Changes?");
/// The question before saving over a file, `%s` the document's title.
pub const SAVE_CHANGES_TO: Message = Message::new("Save Changes to \u{201c}%s\u{201d}?");
/// The question before discarding a document's changes, `%s` its title.
pub const DISCARD_CHANGES_TO: Message = Message::new("Discard Changes to \u{201c}%s\u{201d}?");
/// What discarding does.
pub const DISCARD_LOSES: Message = Message::new("Unsaved changes will be permanently lost.");
/// The question before the history of recent documents is cleared.
pub const CLEAR_HISTORY: Message = Message::new("Clear File History?");
/// What clearing the history does.
pub const CLEAR_HISTORY_FINAL: Message = Message::new("This action cannot be undone");
/// Clearing the history.
pub const CLEAR_ALL: Message = Message::new("_Clear All");

/// The zoom buttons' tooltips and names.
pub const ZOOM_IN: Message = Message::new("Zoom In");
/// The zoom-in button's accessible name.
pub const ZOOM_IN_NAME: Message = Message::new("Zoom in");
/// The zoom-out button's tooltip.
pub const ZOOM_OUT: Message = Message::new("Zoom Out");
/// The zoom-out button's accessible name.
pub const ZOOM_OUT_NAME: Message = Message::new("Zoom out");
/// The zoom label's tooltip.
pub const RESET_ZOOM: Message = Message::new("Reset Zoom");

/// The line ending of Unix.
pub const LINE_FEED: Message = Message::new("Unix/Linux (LF)");
/// The line ending of Windows.
pub const CARRIAGE_RETURN_LINE_FEED: Message = Message::new("Windows (CR+LF)");
/// The line ending of the classic Mac OS.
pub const CARRIAGE_RETURN: Message = Message::new("Mac OS Classic (CR)");
/// Indenting with spaces.
pub const SPACE: Message = Message::new("Space");
/// Indenting with tabs.
pub const TAB: Message = Message::new("Tab");
/// A document without a language.
pub const PLAIN_TEXT: Message = Message::new("Plain Text");

/// How long ago a recent document was opened: within the minute.
pub const JUST_NOW: Message = Message::new("Just now");
/// Within the hour.
pub const AN_HOUR_AGO: Message = Message::new("An hour ago");
/// The day before.
pub const YESTERDAY: Message = Message::new("Yesterday");
/// About a year before.
pub const A_YEAR_AGO: Message = Message::new("About a year ago");
/// Years before, `%u` how many.
pub const YEARS_AGO: Message = Message::counted("About %u year ago", "About %u years ago");

/// A failure of the session's file, said in an alert over the window as
/// the program quits (new in the port: upstream kept it to its log).
pub const SESSION_UNSAVED: Message = Message::new("The session could not be saved");
/// Unsaved changes that could not be kept as a draft (new in the port:
/// upstream kept it to its log), said in a banner over the page and in the
/// alert as the program quits: `%s` the document's title, then why.
pub const DRAFT_UNKEPT: Message =
    Message::new("The unsaved changes of \u{201c}%s\u{201d} could not be kept: %s");
/// Why a draft was not kept as the program quits, said after
/// [`DRAFT_UNKEPT`]'s colon: the session's list of drafts is full (new in
/// the port: upstream kept it to its log).
pub const DRAFTS_FULL: Message =
    Message::new("the list of drafts is full; save or discard other unsaved documents");
/// A print that failed (new in the port: upstream kept it to its log).
pub const PRINT_FAILED: Message = Message::new("The document could not be printed");
/// A file that could not be opened (new in the port: upstream kept it to its
/// log), `%s` its name.
pub const OPEN_FAILED: Message = Message::new("Could Not Open File");
/// The text view's context menu item that trims the blanks every line ends
/// in (new in the port).
pub const TRIM_TRAILING_WHITESPACE: Message = Message::new("Trim Trailing Whitespace");
/// The items the editor adds to `GtkTextView`'s own context menu, in their
/// order. None has an access key: GTK's catalogues give GTK's items theirs,
/// which no catalogue of the app's can keep clear of (the rulebook, R9.5).
pub const CONTEXT_MENU: [Message; 1] = [TRIM_TRAILING_WHITESPACE];
/// A save made by itself that failed, said in a banner over the page while
/// the document is saved by hand alone (new in the port): `%s` the
/// document's title, then why.
pub const AUTOSAVE_FAILED: Message = Message::new(
    "\u{201c}%s\u{201d} could not be saved automatically, and is saved automatically again once it is saved by hand: %s",
);
/// A text that is only the part an earlier read in part took in, its
/// draft and its file gone since, said in a banner over the page until it
/// is saved or read from its file (new in the port): `%s` the document's
/// title.
pub const REMNANT: Message = Message::new(
    "\u{201c}%s\u{201d} could be read only in part and is gone: this is the part that was read",
);
/// The same said of a document in the question at closing, below the
/// folder it is saved in (new in the port).
pub const REMNANT_UNSAVED: Message =
    Message::new("Could be read only in part and is gone: only the part that was read is saved");
/// The title of the dialog that chooses the folder a window opens (new in
/// the port).
pub const OPEN_FOLDER: Message = Message::new("Open Folder");
/// The toast of a folder the file manager could not be asked to show (new
/// in the port).
pub const FOLDER_NOT_SHOWN: Message = Message::new("The folder could not be opened in Files");
/// The banner of a document in the large-file mode for its size (new in
/// the port: upstream turned the highlighting off without a word).
pub const LARGE_DOCUMENT: Message = Message::new("Highlighting is off for this large document");
/// The banner of a document in the large-file mode for a very long line
/// (new in the port).
pub const LONG_LINES: Message =
    Message::new("Highlighting is off for this document\u{2019}s very long lines");
/// The button of the large-file mode's banner that highlights the document
/// anyway (new in the port).
pub const HIGHLIGHT_ANYWAY: Message = Message::new("Highlight Anyway");
/// A file refused before it is read for its size (new in the port:
/// upstream read any file whole), `%s` its size and then the largest.
pub const FILE_TOO_LARGE: Message =
    Message::new("The file is %s, larger than the %s the Text Editor opens");
/// The submenu of the actions apps offer on the file shown past the main
/// menu's first few (new in the port, decision 0329).
pub const MORE_ACTIONS: Message = Message::new("_More Actions");
/// An action an app offers on the file shown that did not run (new in the
/// port, decision 0329), `%s` what the menu said.
pub const COULD_NOT_RUN: Message = Message::new("Could not run \u{201c}%s\u{201d}");

/// The headings and titles of the shortcuts dialog, in upstream's context
/// `shortcut window`, and those the port adds there.
pub mod shortcuts {
    use super::Message;

    /// Upstream's context of the shortcuts dialog.
    const CONTEXT: &str = "shortcut window";

    /// The section of windows and tabs.
    pub const WINDOWS: Message = Message::in_context(CONTEXT, "Windows");
    /// Opening a window.
    pub const NEW_WINDOW: Message = Message::in_context(CONTEXT, "New window");
    /// Moving a document to a window of its own.
    pub const MOVE_TO_NEW_WINDOW: Message =
        Message::in_context(CONTEXT, "Move document to new window");
    /// The next tab.
    pub const NEXT_TAB: Message = Message::in_context(CONTEXT, "Move to next tab");
    /// The previous tab.
    pub const PREVIOUS_TAB: Message = Message::in_context(CONTEXT, "Move to previous tab");
    /// The tab of a number (new in the port: upstream bound the keys and did
    /// not list them).
    pub const TAB_BY_NUMBER: Message = Message::in_context(CONTEXT, "Move to tab by its number");
    /// Moving a tab after the next.
    pub const REORDER_AFTER: Message = Message::in_context(CONTEXT, "Reorder after next tab");
    /// Moving a tab before the previous.
    pub const REORDER_BEFORE: Message = Message::in_context(CONTEXT, "Reorder before previous tab");
    /// Opening the tab closed last.
    pub const RESTORE_CLOSED_TAB: Message =
        Message::in_context(CONTEXT, "Restore previously closed tab");
    /// The section of zoom.
    pub const ZOOM: Message = Message::in_context(CONTEXT, "Zoom");
    /// Zooming in.
    pub const ZOOM_IN: Message = Message::in_context(CONTEXT, "Zoom In");
    /// Zooming out.
    pub const ZOOM_OUT: Message = Message::in_context(CONTEXT, "Zoom Out");
    /// Zooming back.
    pub const RESET_ZOOM: Message = Message::in_context(CONTEXT, "Reset Zoom");
    /// The section of documents.
    pub const DOCUMENTS: Message = Message::in_context(CONTEXT, "Documents");
    /// A new document.
    pub const NEW_DOCUMENT: Message = Message::in_context(CONTEXT, "New document");
    /// The file dialog.
    pub const BROWSE: Message = Message::in_context(CONTEXT, "Browse to open document");
    /// The folder dialog (new in the port).
    pub const BROWSE_FOLDER: Message = Message::in_context(CONTEXT, "Browse to open folder");
    /// The folder pane (new in the port).
    pub const FOLDER_PANE: Message = Message::in_context(CONTEXT, "Toggle folder pane");
    /// The open popover's search.
    pub const FIND_DOCUMENT: Message = Message::in_context(CONTEXT, "Find document by name");
    /// Saving.
    pub const SAVE: Message = Message::in_context(CONTEXT, "Save");
    /// Saving under another name.
    pub const SAVE_AS: Message = Message::in_context(CONTEXT, "Save As");
    /// Printing (new in the port: upstream bound the key and did not list
    /// it).
    pub const PRINT: Message = Message::in_context(CONTEXT, "Print");
    /// Finding and replacing.
    pub const FIND_REPLACE: Message = Message::in_context(CONTEXT, "Find/Replace");
    /// Closing a document.
    pub const CLOSE_DOCUMENT: Message = Message::in_context(CONTEXT, "Close document");
    /// The properties.
    pub const PROPERTIES: Message = Message::in_context(CONTEXT, "Open document properties");
    /// The section of the clipboard.
    pub const CLIPBOARD: Message = Message::in_context(CONTEXT, "Copy and Paste");
    /// Copying.
    pub const COPY: Message = Message::in_context(CONTEXT, "Copy selected text to clipboard");
    /// Cutting.
    pub const CUT: Message = Message::in_context(CONTEXT, "Cut selected text to clipboard");
    /// Pasting.
    pub const PASTE: Message = Message::in_context(CONTEXT, "Paste text from clipboard");
    /// Copying everything.
    pub const COPY_ALL: Message = Message::in_context(CONTEXT, "Copy all to clipboard");
    /// Duplicating the cursor's line or the selected lines (new in the
    /// port: upstream's "Copy current line down" copied the selected text).
    pub const DUPLICATE_LINES: Message =
        Message::in_context(CONTEXT, "Duplicate current or selected lines");
    /// The section of undo and redo.
    pub const UNDO_REDO: Message = Message::in_context(CONTEXT, "Undo and Redo");
    /// Undoing.
    pub const UNDO: Message = Message::in_context(CONTEXT, "Undo previous command");
    /// Redoing.
    pub const REDO: Message = Message::in_context(CONTEXT, "Redo previous command");
    /// The section of editing.
    pub const EDITING: Message = Message::in_context(CONTEXT, "Editing");
    /// The emoji chooser.
    pub const EMOJI: Message = Message::in_context(CONTEXT, "Insert emoji into document");
    /// Searching.
    pub const SEARCH: Message = Message::in_context(CONTEXT, "Search within the document");
    /// Replacing.
    pub const REPLACE: Message =
        Message::in_context(CONTEXT, "Search and replace within the document");
    /// The next match, as the search bar's button names it.
    pub const NEXT_MATCH: Message = Message::new("Next Match");
    /// The previous match.
    pub const PREVIOUS_MATCH: Message = Message::new("Previous Match");
    /// Closing the search bar.
    pub const CLOSE_SEARCH: Message = Message::new("Close Search");
    /// Incrementing a number.
    pub const INCREMENT: Message = Message::in_context(CONTEXT, "Increment number at cursor");
    /// Decrementing a number.
    pub const DECREMENT: Message = Message::in_context(CONTEXT, "Decrement number at cursor");
    /// Overwriting.
    pub const OVERWRITE: Message = Message::in_context(CONTEXT, "Toggle overwrite");
    /// The caret.
    pub const CARET: Message = Message::in_context(CONTEXT, "Toggle visibility of insertion caret");
    /// The section of selections.
    pub const SELECTIONS: Message = Message::in_context(CONTEXT, "Selections");
    /// Selecting everything.
    pub const SELECT_ALL: Message = Message::in_context(CONTEXT, "Select all");
    /// Selecting a line.
    pub const SELECT_LINE: Message = Message::in_context(CONTEXT, "Select current line");
    /// The section of movements.
    pub const MOVEMENTS: Message = Message::in_context(CONTEXT, "Movements");
    /// The start of the document.
    pub const DOCUMENT_START: Message =
        Message::in_context(CONTEXT, "Move to beginning of document");
    /// The end of the document.
    pub const DOCUMENT_END: Message = Message::in_context(CONTEXT, "Move to end of document");
    /// The previous paragraph.
    pub const PARAGRAPH_START: Message =
        Message::in_context(CONTEXT, "Move to start of previous paragraph");
    /// The next paragraph.
    pub const PARAGRAPH_END: Message =
        Message::in_context(CONTEXT, "Move to end of next paragraph");
    /// Lines up.
    pub const LINES_UP: Message = Message::in_context(CONTEXT, "Move current or selected lines up");
    /// Lines down.
    pub const LINES_DOWN: Message =
        Message::in_context(CONTEXT, "Move current or selected lines down");
    /// Going to a line.
    pub const GO_TO_LINE: Message = Message::in_context(CONTEXT, "Go to line");
    /// The section of deletion.
    pub const DELETION: Message = Message::in_context(CONTEXT, "Deletion");
    /// Deleting to a word's start.
    pub const DELETE_WORD_START: Message =
        Message::in_context(CONTEXT, "Delete from cursor to word start");
    /// Deleting to a word's end.
    pub const DELETE_WORD_END: Message =
        Message::in_context(CONTEXT, "Delete from cursor to word end");
    /// Deleting to a paragraph's start.
    pub const DELETE_PARAGRAPH_START: Message =
        Message::in_context(CONTEXT, "Delete from cursor to paragraph start");
    /// Deleting to a paragraph's end.
    pub const DELETE_PARAGRAPH_END: Message =
        Message::in_context(CONTEXT, "Delete from cursor to paragraph end");
    /// Deleting a line.
    pub const DELETE_LINE: Message = Message::in_context(CONTEXT, "Delete the current line");
    /// The section of everything else.
    pub const GENERAL: Message = Message::in_context(CONTEXT, "General");
    /// The preferences.
    pub const PREFERENCES: Message = Message::in_context(CONTEXT, "Show preferences");
    /// The manual (new in the port: upstream's Help had no key in its
    /// dialog).
    pub const HELP: Message = Message::in_context(CONTEXT, "Show help");
    /// This dialog.
    pub const SHORTCUTS: Message = Message::in_context(CONTEXT, "Show keyboard shortcuts");
    /// Wrapping text.
    pub const WRAP: Message = Message::in_context(CONTEXT, "Toggle text wrapping");
    /// Fullscreen, as the main menu names it.
    pub const FULLSCREEN: Message = Message::new("Fullscreen");
    /// The main menu, as its button names it.
    pub const MAIN_MENU: Message = Message::new("Main Menu");
    /// Quitting (new in the port: upstream bound the key and did not list
    /// it).
    pub const QUIT: Message = Message::in_context(CONTEXT, "Quit");

    /// Every message of the dialog.
    #[must_use]
    pub fn all() -> Vec<Message> {
        vec![
            WINDOWS,
            NEW_WINDOW,
            MOVE_TO_NEW_WINDOW,
            NEXT_TAB,
            PREVIOUS_TAB,
            TAB_BY_NUMBER,
            REORDER_AFTER,
            REORDER_BEFORE,
            RESTORE_CLOSED_TAB,
            ZOOM,
            ZOOM_IN,
            ZOOM_OUT,
            RESET_ZOOM,
            DOCUMENTS,
            NEW_DOCUMENT,
            BROWSE,
            BROWSE_FOLDER,
            FOLDER_PANE,
            FIND_DOCUMENT,
            SAVE,
            SAVE_AS,
            PRINT,
            FIND_REPLACE,
            CLOSE_DOCUMENT,
            PROPERTIES,
            CLIPBOARD,
            COPY,
            CUT,
            PASTE,
            COPY_ALL,
            DUPLICATE_LINES,
            UNDO_REDO,
            UNDO,
            REDO,
            EDITING,
            EMOJI,
            SEARCH,
            REPLACE,
            NEXT_MATCH,
            PREVIOUS_MATCH,
            CLOSE_SEARCH,
            INCREMENT,
            DECREMENT,
            OVERWRITE,
            CARET,
            SELECTIONS,
            SELECT_ALL,
            SELECT_LINE,
            MOVEMENTS,
            DOCUMENT_START,
            DOCUMENT_END,
            PARAGRAPH_START,
            PARAGRAPH_END,
            LINES_UP,
            LINES_DOWN,
            GO_TO_LINE,
            DELETION,
            DELETE_WORD_START,
            DELETE_WORD_END,
            DELETE_PARAGRAPH_START,
            DELETE_PARAGRAPH_END,
            DELETE_LINE,
            GENERAL,
            PREFERENCES,
            HELP,
            SHORTCUTS,
            WRAP,
            FULLSCREEN,
            MAIN_MENU,
            QUIT,
        ]
    }
}

/// Every message of this module, for the translation template.
#[must_use]
pub fn all() -> Vec<Message> {
    let mut all = vec![
        TEXT_EDITOR,
        SUMMARY,
        ABOUT,
        OPTION_IGNORE_SESSION,
        OPTION_NEW_WINDOW,
        OPTION_STANDALONE,
        OPTION_VERSION,
        OPTION_FILES,
        STANDARD_INPUT_TWICE,
        NEW_DOCUMENT,
        DRAFT,
        ADMINISTRATOR,
        WINDOW_TITLE,
        UNSAVED_DOCUMENTS,
        DRAFT_TITLED,
        FILE_TITLED,
        NEW_FILE,
        POSITION,
        SAVE_FAILED,
        CLOSE,
        CANCEL,
        SAVE,
        DISCARD,
        DISCARD_ALL,
        SAVE_CHANGES,
        SAVE_CHANGES_TO,
        DISCARD_CHANGES_TO,
        DISCARD_LOSES,
        CLEAR_HISTORY,
        CLEAR_HISTORY_FINAL,
        CLEAR_ALL,
        ZOOM_IN,
        ZOOM_IN_NAME,
        ZOOM_OUT,
        ZOOM_OUT_NAME,
        RESET_ZOOM,
        LINE_FEED,
        CARRIAGE_RETURN_LINE_FEED,
        CARRIAGE_RETURN,
        SPACE,
        TAB,
        PLAIN_TEXT,
        JUST_NOW,
        AN_HOUR_AGO,
        YESTERDAY,
        A_YEAR_AGO,
        YEARS_AGO,
        SESSION_UNSAVED,
        DRAFT_UNKEPT,
        DRAFTS_FULL,
        PRINT_FAILED,
        OPEN_FAILED,
        TRIM_TRAILING_WHITESPACE,
        AUTOSAVE_FAILED,
        REMNANT,
        REMNANT_UNSAVED,
        OPEN_FOLDER,
        FOLDER_NOT_SHOWN,
        LARGE_DOCUMENT,
        LONG_LINES,
        HIGHLIGHT_ANYWAY,
        FILE_TOO_LARGE,
        MORE_ACTIONS,
        COULD_NOT_RUN,
    ];
    all.extend(shortcuts::all());
    all.extend(crate::language_dialog::messages());
    all.extend(crate::open_popover::messages());
    all.extend(crate::print::messages());
    all.extend(crate::properties::messages());
    all.extend(crate::recent::messages());
    all.extend(crate::save_changes::messages());
    all.extend(crate::search_bar::messages());
    all.sort();
    all.dedup();
    all
}

/// A message without arguments, in the user's language.
#[must_use]
pub fn translated(message: Message) -> String {
    filled(message, &[])
}

/// A message in the user's language, its placeholders filled with
/// `arguments` in order: looked up by its context in the program's domain.
#[must_use]
pub fn filled(message: Message, arguments: &[&str]) -> String {
    let template = translation::message(DOMAIN, &message);
    atomos_gettext::filled(&template, &owned(arguments))
}

/// A counted message in the user's language, in the form the language uses
/// for `count`, its placeholders filled with `arguments`.
#[must_use]
pub fn counted(message: Message, count: u64, arguments: &[&str]) -> String {
    let template = translation::counted(DOMAIN, &message, count);
    atomos_gettext::filled(&template, &owned(arguments))
}

/// The arguments as the filler takes them.
fn owned(arguments: &[&str]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect()
}

/// What a message's placeholders stand for, said to its translator in the
/// template, for the messages that have any.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        ADMINISTRATOR => Some("translators: %s is replaced with the path on the filesystem"),
        WINDOW_TITLE => Some(
            "translators: the first %s is replaced with the title, the second %s is replaced with the subtitle",
        ),
        SAVE_CHANGES_TO | DISCARD_CHANGES_TO => {
            Some("translators: %s is replaced with the document title")
        }
        DRAFT_TITLED => Some("translators: %s is replaced with the title of the draft"),
        FILE_TITLED => Some("translators: %s is replaced with the name of the file"),
        NEW_FILE => Some("translators: %s is replaced with the name the document will be saved as"),
        POSITION => Some("translators: the first %u is the line, the second %u the column"),
        COULD_NOT_RUN => {
            Some("translators: %s is what an app offers to do with a file, such as Open in Console")
        }
        YEARS_AGO => Some("translators: %u is the number of years"),
        DRAFT_UNKEPT => Some(
            "translators: the first %s is replaced with the document title, the second %s with why its changes could not be written",
        ),
        DRAFTS_FULL => Some(
            "translators: why a document's unsaved changes could not be kept, said after the colon of the message that names the document",
        ),
        AUTOSAVE_FAILED => Some(
            "translators: the first %s is replaced with the document title, the second %s with why it could not be saved",
        ),
        REMNANT => Some(
            "translators: a banner over a text that is only what an earlier read could take in of a document gone since, its file or its draft; %s is replaced with the document title",
        ),
        FILE_TOO_LARGE => Some(
            "translators: the first %s is replaced with the file's size, the second %s with the largest size opened, both as GLib writes sizes, such as \u{201c}1.1 GB\u{201d}",
        ),
        _ => crate::print::note(message).or_else(|| crate::search_bar::note(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::{Message, YEARS_AGO, counted};

    /// A counted message takes the form its count asks, filled; without a
    /// catalogue, English's.
    #[test]
    fn a_counted_message_takes_the_form_of_its_count() {
        assert_eq!(counted(YEARS_AGO, 1, &["1"]), "About 1 year ago");
        assert_eq!(counted(YEARS_AGO, 3, &["3"]), "About 3 years ago");
        let unpaired = Message::new("%u time");
        assert_eq!(
            counted(unpaired, 2, &["2"]),
            "2 time",
            "a message without a plural form is its own plural"
        );
    }
}
