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

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_desktop_vocabulary::{acts, finality};
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-text-editor";

/// The program's name.
pub const TEXT_EDITOR: Message = Message::new("Text Editor");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("View and edit text files");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("A_bout Text Editor");

/// The option `--ignore-session`.
pub const OPTION_IGNORE_SESSION: Message = Message::new("Do not restore session at startup");
/// The option `--new-window`.
pub const OPTION_NEW_WINDOW: Message = Message::new("Open provided files in a new window");
/// The option `--standalone`.
pub const OPTION_STANDALONE: Message =
    Message::new("Run a new instance of Text Editor (implies --ignore-session)");
/// What the command line takes beside its options.
pub const OPTION_FILES: Message = Message::new("[FILES\u{2026}]");
/// Standard input named twice on the command line.
pub const STANDARD_INPUT_TWICE: Message =
    Message::new("Standard input was requested multiple times. Ignoring request.");

/// The title of a document that has neither a file nor a first line.
pub const NEW_DOCUMENT: Label = Label::new("New Document");
/// The subtitle of a document without a file.
pub const DRAFT: Message = Message::new("Draft");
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
pub const CLOSE: Label = Label::new("_Close");
/// Keeping what is open.
pub const CANCEL: Label = Label::new("_Cancel");
/// Saving.
pub const SAVE: Label = Label::new("_Save");
/// Discarding.
pub const DISCARD: Label = Label::new("_Discard");
/// Discarding every document.
pub const DISCARD_ALL: Label = Label::new("_Discard All");
/// The question before closing documents that are not saved.
pub const SAVE_CHANGES: Message = Message::new("Save Changes?");
/// The question before saving over a file, `%s` the document's title.
pub const SAVE_CHANGES_TO: Message = Message::new("Save Changes to \u{201c}%s\u{201d}?");
/// The question before discarding a document's changes, `%s` its title.
pub const DISCARD_CHANGES_TO: Message = Message::new("Discard Changes to \u{201c}%s\u{201d}?");
/// The question before the history of recent documents is cleared.
pub const CLEAR_HISTORY: Message = Message::new("Clear File History?");
/// What clearing the history clears, and what it keeps (new in the port:
/// upstream said only that it cannot be undone).
pub const CLEAR_HISTORY_KEEPS: Message =
    Message::new("Recent files are removed from the list. Drafts are kept.");
/// What discarding changes, reading a document again in another encoding
/// and clearing the history say: the desktop's one sentence of a final act
/// (R23.6), after the history's own sentence of what goes.
pub const CANNOT_BE_UNDONE: Message = finality::CANNOT_BE_UNDONE;
/// The empty page's hint: `%1$s` the key of a new tab, `%2$s` the key that
/// opens a document, each read from the key table (new in the port: upstream
/// wrote the keys into the text, and named the key of a new window).
pub const EMPTY_HINT: Message =
    Message::new("Create a new document (%1$s), or open an existing one (%2$s)");
/// The empty page's button: the desktop's New Tab.
pub const NEW_TAB: Label = Label::command_of(acts::NEW_TAB);
/// Clearing the history.
pub const CLEAR_ALL: Label = Label::new("_Clear All");
/// The question before a draft is deleted, `%s` its title (new in the
/// port: upstream deleted a draft taken off the list without asking).
pub const DELETE_DRAFT_ASKED: Message = Message::new("Delete \u{201c}%s\u{201d}?");
/// What deleting a draft loses (new in the port).
pub const DRAFT_TEXT_LOST: Message = Message::new("Its text is lost.");
/// Deleting a draft, the answer to [`DELETE_DRAFT_ASKED`] (new in the
/// port).
pub const DELETE_DRAFT: Label = Label::new("_Delete Draft");
/// The tooltip and the name of a recent file's remove button, which
/// takes the file off the list (new in the port: upstream said "Remove").
pub const REMOVE_FROM_LIST: Label = Label::new("Remove From List");
/// The tooltip and the name of a draft's remove button, which asks
/// [`DELETE_DRAFT_ASKED`] (new in the port: upstream said "Remove").
pub const DELETE_DRAFT_FROM_LIST: Label = Label::new("Delete Draft");

/// What the bar of a restored draft says, `%s` when it was last changed,
/// in the person's zone (new in the port: upstream said "Unsaved document
/// has been restored.").
pub const RESTORED_DRAFT_CHANGED: Message = Message::new("Last changed %s. Not saved yet.");
/// What the bar of a file's restored draft says, `%s` when its changes
/// were last made (new in the port: upstream said "Unsaved changes to the
/// document have been restored.").
pub const RESTORED_CHANGES_FROM: Message =
    Message::new("Changes from %s, not saved to the file yet.");
/// What a draft's properties say in place of a file's name (new in the
/// port: upstream showed a dash, and the location "Draft" with a folder
/// to open).
pub const NOT_SAVED_YET: Message = Message::new("Not saved yet");

/// The zoom buttons' tooltips and names.
pub const ZOOM_IN: Label = Label::new("Zoom In");
/// The zoom-in button's accessible name.
pub const ZOOM_IN_NAME: Message = Message::new("Zoom in");
/// The zoom-out button's tooltip.
pub const ZOOM_OUT: Label = Label::new("Zoom Out");
/// The zoom-out button's accessible name.
pub const ZOOM_OUT_NAME: Message = Message::new("Zoom out");
/// The zoom label's tooltip.
pub const RESET_ZOOM: Label = Label::new("Reset Zoom");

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
pub const TRIM_TRAILING_WHITESPACE: Label = Label::new("Trim Trailing Whitespace");
/// The items the editor adds to `GtkTextView`'s own context menu, in their
/// order. None has an access key: GTK's catalogues give GTK's items theirs,
pub const CONTEXT_MENU: [Message; 1] = [TRIM_TRAILING_WHITESPACE.message()];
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
/// What the bar of a file changed elsewhere says where another program
/// renamed the file within its folder (new in the port: upstream said it
/// was changed, and its Save wrote the file anew under its old name), `%s`
/// its new name.
pub const RENAMED: Message =
    Message::new("The file was renamed to \u{201c}%s\u{201d} by another program.");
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
/// The banner of a document whose lines are wrapped, for a line longer than
/// the longest a line is shown with, read-only and not highlighted (new in
/// the port, the desktop's rule R12.7): `%s` the longest line's characters,
/// then the most a line is shown with, counted by the first.
pub const WRAPPED_LINES: Message = Message::counted(
    "Read-only and not highlighted: the longest line has %s character, more than the %s a line is shown with, so the lines are wrapped",
    "Read-only and not highlighted: the longest line has %s characters, more than the %s a line is shown with, so the lines are wrapped",
);
/// The button of the large-file mode's banner that highlights the document
/// anyway (new in the port).
pub const HIGHLIGHT_ANYWAY: Label = Label::new("Highlight Anyway");
/// A file refused before it is read for its size (new in the port:
/// upstream read any file whole), `%s` its size and then the largest.
pub const FILE_TOO_LARGE: Message =
    Message::new("The file is %s, larger than the %s the Text Editor opens");
/// A read stopped once it had read more text than the largest, whatever
/// it read -- a file, standard input, a place whose size is not told (new
/// in the port, the desktop's rule R12.7): `%s` what was read, then the
/// largest.
pub const READ_TOO_LARGE: Message =
    Message::new("The read was stopped after %s, more than the %s the Text Editor opens");
/// The submenu of the actions apps offer on the file shown past the main
/// menu's first few (new in the port, decision 0329).
pub const MORE_ACTIONS: Message = Message::new("_More Actions");
/// An action an app offers on the file shown that did not run (new in the
/// port, decision 0329), `%s` what the menu said.
pub const COULD_NOT_RUN: Message = Message::new("Could not run \u{201c}%s\u{201d}");

/// A folder refused before it is read (new in the port: upstream read on
/// and failed with GIO's words).
pub const NOT_A_FILE_FOLDER: Message = Message::new("A folder cannot be opened as a document");
/// A named pipe refused before it is read (new in the port: upstream
/// waited on it for good).
pub const NOT_A_FILE_PIPE: Message = Message::new("A named pipe cannot be opened as a document");
/// A socket refused before it is read (new in the port).
pub const NOT_A_FILE_SOCKET: Message = Message::new("A socket cannot be opened as a document");
/// A device refused before it is read (new in the port).
pub const NOT_A_FILE_DEVICE: Message = Message::new("A device cannot be opened as a document");
/// Bytes that are not text refused before they are read (new in the
/// port: upstream showed each as its code, #578), `%s` their type as the
/// person's language names it.
pub const NOT_TEXT: Message = Message::new("This file is not text (%s)");
/// The type of a file its file system names none for (new in the port).
pub const UNKNOWN_TYPE: Message = Message::new("unknown type");
/// A file whose type says text refused for a zero byte among its first
/// bytes (new in the port, clarity round 79): what was found, and how such
/// a file opens where it is a text in UTF-16 or UTF-32 without its mark.
pub const ZERO_BYTE: Message = Message::new(
    "This file holds a zero byte, which no text in UTF-8 or a legacy encoding holds. A text in UTF-16 or UTF-32 without its byte order mark holds such bytes, and opens when that encoding is chosen in the Open dialog.",
);
/// An address of the administrator's refused (the coordinator's ruling of
/// 2026-12-28: upstream read and wrote the file as the administrator).
pub const NOT_AS_ADMINISTRATOR: Message = Message::new(
    "The Text Editor does not open files as the administrator: the system\u{2019}s own come from its configuration",
);
/// A file that could not be read, said as GIO says it (new in the port:
/// the file is looked at before GtkSourceView's loader reads it), `%s`
/// its path, then why.
pub const NOT_READ: Message = Message::new("\u{201c}%s\u{201d} could not be read: %s");
/// A save refused for characters its encoding cannot hold (new in the
/// port: upstream failed with iconv's words), `%u` how many, `%s` the
/// encoding's registered name.
pub const UNENCODABLE: Message = Message::counted(
    "%u character cannot be written in %s",
    "%u characters cannot be written in %s",
);
/// The heading of the question before such a save (new in the port).
pub const SAVE_AS_UTF8_HEADING: Message = Message::new("Save as UTF-8?");
/// Its body, `%u` how many characters, `%s` the encoding's registered
/// name.
pub const UNENCODABLE_ASKED: Message = Message::counted(
    "%u character cannot be written in %s. UTF-8 holds every character.",
    "%u characters cannot be written in %s. UTF-8 holds every character.",
);
/// Its answer that saves in UTF-8.
pub const SAVE_AS_UTF8: Label = Label::new("Save as _UTF-8");
/// The heading of the question before a document with changes is read
/// again in another encoding (GNOME Text Editor's newer "Reload with a
/// Different Encoding?", 9383f5c, in this port's words).
pub const REOPEN_HEADING: Message = Message::new("Reopen With a Different Encoding?");
/// Its answer that reads it again (upstream's "_Discard Changes and
/// Reload", in this port's words).
pub const DISCARD_AND_REOPEN: Label = Label::new("_Discard Changes and Reopen");
/// What is shown of a text whose bytes were not all read, and why the file
/// is open read-only, said whole where the encoding is chosen, the
/// properties' encoding row, and where a save over it is refused, the
/// alert: `%s` the encoding it was read in, by its name (the coordinator's
/// ruling on U+0000, 2026-12-29 20:1x, and of 2026-12-30).
pub const BYTES_SHOWN: Message = Message::new(
    "The file, read as %s, holds bytes that cannot be shown as characters, such as a zero byte, so they are shown as their codes, such as \\00, and the file is open read-only and never saved over.",
);
/// The bar over a text whose bytes were not all read (upstream's newer
/// heading, 9383f5c's series, is the bar's), in one short sentence, so
/// that the bar stands whole over the text at 360 by 294 (the
/// coordinator's ruling of 2026-12-30): the encoding read and the whole of
/// it are the properties' encoding row's ([`BYTES_SHOWN`]).
pub const CODES_SHOWN: Message = Message::new(
    "Some bytes are shown as their codes, so the file is open read-only and never saved over.",
);
/// The bar over a file no encoding but the last resort read (new in the
/// port: upstream read it in ISO 8859-15 without a word), `%s` that
/// encoding by its name.
pub const LAST_RESORT: Message = Message::new(
    "No encoding of this file was found, so it was read as %s, which writes every byte back as it was. If letters look wrong, reopen it in its own encoding.",
);
/// The bar over a file read in the legacy set of the person's language,
/// which reads many a file written in another set without a fault (new in
/// the port: upstream read it in ISO 8859-15 without a word), `%s` that
/// set by its name.
pub const LEGACY_READ: Message = Message::new("Read as %s: this file is not UTF-8.");
/// The question before a copy is saved with codes shown in the place of
/// the bytes they stand for (new in the port): the file itself is never
/// saved over.
pub const SAVE_CODES_HEADING: Message = Message::new("Save the Codes as Text?");
/// What saving the codes does, said in the question.
pub const SAVE_CODES_ASKED: Message = Message::new(
    "Bytes no encoding read are shown as codes, such as \\89. Saving writes the codes in their place, and those bytes are lost.",
);
/// The act of the question that saves the codes as text.
pub const SAVE_CODES: Label = Label::new("_Save With Codes");
/// The encoding a document's file was read in, as the properties say it
/// (new in the port), `%s` its name.
pub const READ_AS: Message = Message::new("Read as %s");
/// The encoding a document's file was last saved in, `%s` its name.
pub const SAVED_AS: Message = Message::new("Saved as %s");
/// The banner over a file the person may not write (new in the port:
/// upstream marked it with a lock alone and let them type).
pub const READ_ONLY: Message = Message::new("You can read this file but not change it");
/// Its button, which saves the text as another file.
pub const SAVE_A_COPY: Label = Label::new("Save a _Copy");

/// The headings and titles of the shortcuts dialog, in upstream's context
/// `shortcut window`, and those the port adds there.
pub mod shortcuts {
    use atomos_desktop_kit::label::Label;
    use atomos_desktop_vocabulary::acts;

    use super::Message;

    /// Upstream's context of the shortcuts dialog.
    const CONTEXT: &str = "shortcut window";

    /// The section of windows and tabs.
    pub const WINDOWS: Message = Message::in_context(CONTEXT, "Windows");
    /// Opening a window.
    pub const NEW_WINDOW: Label = Label::name_of(acts::NEW_WINDOW);
    /// The next tab.
    pub const NEXT_TAB: Label = Label::name_of(acts::NEXT_TAB);
    /// The previous tab.
    pub const PREVIOUS_TAB: Label = Label::name_of(acts::PREVIOUS_TAB);
    /// The tab of a number (new in the port: upstream bound the keys and did
    /// not list them).
    pub const TAB_BY_NUMBER: Label = Label::in_context(CONTEXT, "Move to Tab by Its Number");
    /// Moving a tab after the next.
    pub const REORDER_AFTER: Label = Label::in_context(CONTEXT, "Reorder After Next Tab");
    /// Moving a tab before the previous.
    pub const REORDER_BEFORE: Label = Label::in_context(CONTEXT, "Reorder Before Previous Tab");
    /// Opening the tab closed last.
    pub const REOPEN_CLOSED_TAB: Label = Label::name_of(acts::REOPEN_CLOSED_TAB);
    /// The section of zoom.
    pub const ZOOM: Message = Message::in_context(CONTEXT, "Zoom");
    /// Zooming in.
    pub const ZOOM_IN: Label = Label::name_of(acts::ZOOM_IN);
    /// Zooming out.
    pub const ZOOM_OUT: Label = Label::name_of(acts::ZOOM_OUT);
    /// Zooming back.
    pub const RESET_ZOOM: Label = Label::name_of(acts::RESET_ZOOM);
    /// The section of documents.
    pub const DOCUMENTS: Message = Message::in_context(CONTEXT, "Documents");
    /// A new document.
    pub const NEW_TAB: Label = Label::name_of(acts::NEW_TAB);
    /// The file dialog.
    pub const OPEN: Label = Label::name_of(acts::OPEN);
    /// The folder dialog (new in the port).
    pub const OPEN_FOLDER: Label = Label::in_context(CONTEXT, "Open Folder");
    /// The folder pane (new in the port).
    pub const FOLDER_PANE: Label = Label::in_context(CONTEXT, "Toggle Folder Pane");
    /// The open popover's search.
    pub const FIND_DOCUMENT: Label = Label::in_context(CONTEXT, "Find Document by Name");
    /// Saving.
    pub const SAVE: Label = Label::name_of(acts::SAVE);
    /// Saving under another name.
    pub const SAVE_AS: Label = Label::name_of(acts::SAVE_AS);
    /// Printing (new in the port: upstream bound the key and did not list
    /// it).
    pub const PRINT: Label = Label::name_of(acts::PRINT);
    /// Finding and replacing.
    pub const FIND: Label = Label::name_of(acts::FIND);
    /// The properties.
    pub const PROPERTIES: Label = Label::name_of(acts::PROPERTIES);
    /// The section of the clipboard.
    pub const CLIPBOARD: Message = Message::in_context(CONTEXT, "Copy and Paste");
    /// Copying.
    pub const COPY: Label = Label::name_of(acts::COPY);
    /// Cutting.
    pub const CUT: Label = Label::name_of(acts::CUT);
    /// Pasting.
    pub const PASTE: Label = Label::name_of(acts::PASTE);
    /// Copying everything.
    pub const COPY_ALL: Label = Label::in_context(CONTEXT, "Copy All to Clipboard");
    /// Duplicating the cursor's line or the selected lines (new in the
    /// port: upstream's "Copy current line down" copied the selected text).
    pub const DUPLICATE_LINES: Label =
        Label::in_context(CONTEXT, "Duplicate Current or Selected Lines");
    /// The section of undo and redo.
    pub const UNDO_REDO: Message = Message::in_context(CONTEXT, "Undo and Redo");
    /// Undoing.
    pub const UNDO: Label = Label::name_of(acts::UNDO);
    /// Redoing.
    pub const REDO: Label = Label::name_of(acts::REDO);
    /// The section of editing.
    pub const EDITING: Message = Message::in_context(CONTEXT, "Editing");
    /// The emoji chooser.
    pub const INSERT_EMOJI: Label = Label::name_of(acts::INSERT_EMOJI);
    /// Replacing.
    pub const FIND_AND_REPLACE: Label = Label::name_of(acts::FIND_AND_REPLACE);
    /// The next match, as the search bar's button names it.
    pub const NEXT_MATCH: Label = Label::new("Next Match");
    /// The previous match.
    pub const PREVIOUS_MATCH: Label = Label::new("Previous Match");
    /// Closing the search bar.
    pub const CLOSE_SEARCH: Label = Label::new("Close Search");
    /// Incrementing a number.
    pub const INCREMENT: Label = Label::in_context(CONTEXT, "Increment Number at Cursor");
    /// Decrementing a number.
    pub const DECREMENT: Label = Label::in_context(CONTEXT, "Decrement Number at Cursor");
    /// Overwriting.
    pub const OVERWRITE: Label = Label::in_context(CONTEXT, "Toggle Overwrite");
    /// The caret.
    pub const CARET: Label = Label::in_context(CONTEXT, "Toggle Visibility of Insertion Caret");
    /// The section of selections.
    pub const SELECTIONS: Message = Message::in_context(CONTEXT, "Selections");
    /// Selecting everything.
    pub const SELECT_ALL: Label = Label::name_of(acts::SELECT_ALL);
    /// Selecting nothing (new in the port: GTK's key, which upstream gave
    /// the number at the cursor).
    pub const SELECT_NONE: Label = Label::name_of(acts::SELECT_NONE);
    /// Selecting a line.
    pub const SELECT_LINE: Label = Label::in_context(CONTEXT, "Select Current Line");
    /// The section of movements.
    pub const MOVEMENTS: Message = Message::in_context(CONTEXT, "Movements");
    /// The start of the document.
    pub const DOCUMENT_START: Label = Label::in_context(CONTEXT, "Move to Beginning of Document");
    /// The end of the document.
    pub const DOCUMENT_END: Label = Label::in_context(CONTEXT, "Move to End of Document");
    /// The previous paragraph.
    pub const PARAGRAPH_START: Label =
        Label::in_context(CONTEXT, "Move to Start of Previous Paragraph");
    /// The next paragraph.
    pub const PARAGRAPH_END: Label = Label::in_context(CONTEXT, "Move to End of Next Paragraph");
    /// Lines up.
    pub const LINES_UP: Label = Label::in_context(CONTEXT, "Move Current or Selected Lines Up");
    /// Lines down.
    pub const LINES_DOWN: Label = Label::in_context(CONTEXT, "Move Current or Selected Lines Down");
    /// Going to a line.
    pub const GO_TO_LINE: Label = Label::in_context(CONTEXT, "Go to Line");
    /// The section of deletion.
    pub const DELETION: Message = Message::in_context(CONTEXT, "Deletion");
    /// Deleting to a word's start.
    pub const DELETE_WORD_START: Label =
        Label::in_context(CONTEXT, "Delete From Cursor to Word Start");
    /// Deleting to a word's end.
    pub const DELETE_WORD_END: Label = Label::in_context(CONTEXT, "Delete From Cursor to Word End");
    /// Deleting to a paragraph's start.
    pub const DELETE_PARAGRAPH_START: Label =
        Label::in_context(CONTEXT, "Delete From Cursor to Paragraph Start");
    /// Deleting to a paragraph's end.
    pub const DELETE_PARAGRAPH_END: Label =
        Label::in_context(CONTEXT, "Delete From Cursor to Paragraph End");
    /// Deleting a line.
    pub const DELETE_LINE: Label = Label::in_context(CONTEXT, "Delete the Current Line");
    /// Wrapping text.
    pub const WRAP: Label = Label::in_context(CONTEXT, "Toggle Text Wrapping");
    /// Fullscreen, as the main menu names it.
    pub const FULLSCREEN: Label = Label::name_of(acts::FULLSCREEN);

    /// Every message of the dialog.
    #[must_use]
    pub fn all() -> Vec<Message> {
        vec![
            WINDOWS,
            NEW_WINDOW.message(),
            NEXT_TAB.message(),
            PREVIOUS_TAB.message(),
            TAB_BY_NUMBER.message(),
            REORDER_AFTER.message(),
            REORDER_BEFORE.message(),
            REOPEN_CLOSED_TAB.message(),
            ZOOM,
            ZOOM_IN.message(),
            ZOOM_OUT.message(),
            RESET_ZOOM.message(),
            DOCUMENTS,
            NEW_TAB.message(),
            OPEN.message(),
            OPEN_FOLDER.message(),
            FOLDER_PANE.message(),
            FIND_DOCUMENT.message(),
            SAVE.message(),
            SAVE_AS.message(),
            PRINT.message(),
            FIND.message(),
            PROPERTIES.message(),
            CLIPBOARD,
            COPY.message(),
            CUT.message(),
            PASTE.message(),
            COPY_ALL.message(),
            DUPLICATE_LINES.message(),
            UNDO_REDO,
            UNDO.message(),
            REDO.message(),
            EDITING,
            INSERT_EMOJI.message(),
            FIND_AND_REPLACE.message(),
            NEXT_MATCH.message(),
            PREVIOUS_MATCH.message(),
            CLOSE_SEARCH.message(),
            INCREMENT.message(),
            DECREMENT.message(),
            OVERWRITE.message(),
            CARET.message(),
            SELECTIONS,
            SELECT_ALL.message(),
            SELECT_NONE.message(),
            SELECT_LINE.message(),
            MOVEMENTS,
            DOCUMENT_START.message(),
            DOCUMENT_END.message(),
            PARAGRAPH_START.message(),
            PARAGRAPH_END.message(),
            LINES_UP.message(),
            LINES_DOWN.message(),
            GO_TO_LINE.message(),
            DELETION,
            DELETE_WORD_START.message(),
            DELETE_WORD_END.message(),
            DELETE_PARAGRAPH_START.message(),
            DELETE_PARAGRAPH_END.message(),
            DELETE_LINE.message(),
            WRAP.message(),
            FULLSCREEN.message(),
        ]
    }
}

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 17] = [
    NEW_TAB,
    ABOUT,
    CLOSE,
    CANCEL,
    CLEAR_ALL,
    DELETE_DRAFT,
    DELETE_DRAFT_FROM_LIST,
    REMOVE_FROM_LIST,
    DISCARD,
    DISCARD_ALL,
    SAVE,
    HIGHLIGHT_ANYWAY,
    TRIM_TRAILING_WHITESPACE,
    SAVE_AS_UTF8,
    DISCARD_AND_REOPEN,
    SAVE_A_COPY,
    SAVE_CODES,
];

/// Every message of this module, for the translation template.
#[must_use]
pub fn all() -> Vec<Message> {
    let mut all = vec![
        TEXT_EDITOR,
        SUMMARY,
        ABOUT.message(),
        OPTION_IGNORE_SESSION,
        OPTION_NEW_WINDOW,
        OPTION_STANDALONE,
        OPTION_FILES,
        STANDARD_INPUT_TWICE,
        NEW_DOCUMENT.message(),
        DRAFT,
        WINDOW_TITLE,
        UNSAVED_DOCUMENTS,
        DRAFT_TITLED,
        FILE_TITLED,
        NEW_FILE,
        POSITION,
        SAVE_FAILED,
        CLOSE.message(),
        CANCEL.message(),
        SAVE.message(),
        DISCARD.message(),
        DISCARD_ALL.message(),
        SAVE_CHANGES,
        SAVE_CHANGES_TO,
        DISCARD_CHANGES_TO,
        CANNOT_BE_UNDONE,
        CLEAR_HISTORY,
        CLEAR_HISTORY_KEEPS,
        EMPTY_HINT,
        NEW_TAB.message(),
        CLEAR_ALL.message(),
        DELETE_DRAFT_ASKED,
        DRAFT_TEXT_LOST,
        DELETE_DRAFT.message(),
        REMOVE_FROM_LIST.message(),
        DELETE_DRAFT_FROM_LIST.message(),
        RESTORED_DRAFT_CHANGED,
        RESTORED_CHANGES_FROM,
        NOT_SAVED_YET,
        ZOOM_IN.message(),
        ZOOM_IN_NAME,
        ZOOM_OUT.message(),
        ZOOM_OUT_NAME,
        RESET_ZOOM.message(),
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
        TRIM_TRAILING_WHITESPACE.message(),
        AUTOSAVE_FAILED,
        REMNANT,
        REMNANT_UNSAVED,
        RENAMED,
        OPEN_FOLDER,
        FOLDER_NOT_SHOWN,
        LARGE_DOCUMENT,
        LONG_LINES,
        WRAPPED_LINES,
        HIGHLIGHT_ANYWAY.message(),
        FILE_TOO_LARGE,
        READ_TOO_LARGE,
        MORE_ACTIONS,
        COULD_NOT_RUN,
    ];
    all.extend(read_and_encoded());
    all.extend(crate::encoding_dialog::messages());
    all.extend(shortcuts::all());
    all.extend(crate::language_dialog::messages());
    all.extend(crate::print::messages());
    all.extend(crate::properties::messages());
    all.extend(crate::recent::messages());
    all.extend(crate::save_changes::messages());
    all.extend(crate::search_bar::messages());
    all.sort();
    all.dedup();
    all
}

/// The messages of a file refused before it is read, of the encoding a
/// text is read in, and of a save in one that cannot hold every character.
fn read_and_encoded() -> Vec<Message> {
    vec![
        NOT_A_FILE_FOLDER,
        NOT_A_FILE_PIPE,
        NOT_A_FILE_SOCKET,
        NOT_A_FILE_DEVICE,
        NOT_TEXT,
        UNKNOWN_TYPE,
        ZERO_BYTE,
        NOT_READ,
        NOT_AS_ADMINISTRATOR,
        UNENCODABLE,
        SAVE_AS_UTF8_HEADING,
        UNENCODABLE_ASKED,
        SAVE_AS_UTF8.message(),
        REOPEN_HEADING,
        DISCARD_AND_REOPEN.message(),
        BYTES_SHOWN,
        CODES_SHOWN,
        LAST_RESORT,
        LEGACY_READ,
        SAVE_CODES_HEADING,
        SAVE_CODES_ASKED,
        SAVE_CODES.message(),
        READ_AS,
        SAVED_AS,
        READ_ONLY,
        SAVE_A_COPY.message(),
    ]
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
        WINDOW_TITLE => Some(
            "translators: the first %s is replaced with the title, the second %s is replaced with the subtitle",
        ),
        SAVE_CHANGES_TO | DISCARD_CHANGES_TO | DELETE_DRAFT_ASKED => {
            Some("translators: %s is replaced with the document title")
        }
        DRAFT_TITLED => Some("translators: %s is replaced with the title of the draft"),
        EMPTY_HINT => Some(
            "translators: %1$s and %2$s are keys, as the keyboard shortcuts dialog names them in your language",
        ),
        FILE_TITLED => Some("translators: %s is replaced with the name of the file"),
        NEW_FILE => Some("translators: %s is replaced with the name the document will be saved as"),
        POSITION => Some("translators: the first %u is the line, the second %u the column"),
        COULD_NOT_RUN => {
            Some("translators: %s is what an app offers to do with a file, such as Open in Console")
        }
        YEARS_AGO => Some("translators: %u is the number of years"),
        RESTORED_DRAFT_CHANGED => Some(
            "translators: %s is replaced with when the draft was last changed, a weekday, a date and a time of day, such as Friday, 1 January 2027, 01:28",
        ),
        RESTORED_CHANGES_FROM => Some(
            "translators: %s is replaced with when the unsaved changes were last made, a weekday, a date and a time of day, such as Friday, 1 January 2027, 01:28",
        ),
        NOT_READ => Some(
            "translators: the first %s is replaced with the path of the file, the second with why it could not be read",
        ),
        NOT_TEXT => Some(
            "translators: %s is replaced with the type of the file as the language names it, such as \u{201c}PNG image\u{201d}",
        ),
        UNENCODABLE | UNENCODABLE_ASKED => Some(
            "translators: %u is replaced with how many characters, %s with the registered name of an encoding, such as \u{201c}ISO-8859-1\u{201d}",
        ),
        BYTES_SHOWN | LAST_RESORT | LEGACY_READ | READ_AS | SAVED_AS => Some(
            "translators: %s is replaced with the name of an encoding, such as \u{201c}Western European (Windows-1252)\u{201d}",
        ),
        DRAFT_UNKEPT => Some(
            "translators: the first %s is replaced with the document title, the second %s with why its changes could not be written",
        ),
        DRAFTS_FULL => Some(
            "translators: why a document's unsaved changes could not be kept, said after the colon of the message that names the document",
        ),
        AUTOSAVE_FAILED => Some(
            "translators: the first %s is replaced with the document title, the second %s with why it could not be saved",
        ),
        RENAMED => Some(
            "translators: the bar over a file another program renamed within its folder; %s is replaced with the file's new name",
        ),
        REMNANT => Some(
            "translators: a banner over a text that is only what an earlier read could take in of a document gone since, its file or its draft; %s is replaced with the document title",
        ),
        FILE_TOO_LARGE => Some(
            "translators: the first %s is replaced with the file's size, the second %s with the largest size opened, both in decimal units with a no-break space before the unit, the file's size rounded up, such as \u{201c}401\u{a0}MB\u{201d}",
        ),
        READ_TOO_LARGE => Some(
            "translators: the first %s is replaced with how much text was read when the read was stopped, the second %s with the largest size opened, both in decimal units with a no-break space before the unit, what was read rounded up, such as \u{201c}401\u{a0}MB\u{201d}",
        ),
        WRAPPED_LINES => Some(
            "translators: a banner over a document shown with its lines wrapped; the first %s is replaced with how many characters its longest line has, the second %s with the most characters a line is shown with, both numbers grouped as the language groups them, such as \u{201c}1,048,576\u{201d} and \u{201c}10,000\u{201d}; the plural form follows the first",
        ),
        _ => crate::print::note(message)
            .or_else(|| crate::search_bar::note(message))
            .or_else(|| crate::encoding_dialog::note(message)),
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
