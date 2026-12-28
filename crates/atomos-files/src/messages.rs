// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME Files
//! 52.alpha writes it (`src/*.c`, `src/resources/ui/shortcuts-dialog.blp`)
//! or as the port adds it, and the one way a message is translated: looked
//! up in the program's domain, then filled.
//!
//! The model's messages -- a name judged, an operation's undo -- are its
//! own (`atomos_files_model::messages`), and so are its errors, which
//! [`said`] words here. The messages of the interface definitions are
//! in `data/ui/`.
//!
//! Every placeholder is upstream's `printf` style (`%s`, `%d`, `%'d`), which
//! [`atomos_gettext::filled`] fills, the desktop's one way; a message with
//! a placeholder says to its translator what it stands for ([`note`]).

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_files_model::messages::Text;
use atomos_gettext::Message;
use atomos_quantity_notation::Count;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-files";

/// The submenu of the actions apps offer on files past the menu's first
/// few (decision 0329).
pub const MORE_ACTIONS: Message = Message::new("More Actio_ns");
/// A file action the app did not run, or Files did not hand it.
pub const COULD_NOT_RUN: Message = Message::new("Could not run “%s”");

// Earlier versions of a file (roadmap M22.23): new in the port, which
// GNOME Files has no such feature of.

/// The title of the dialog of a file's or a folder's earlier versions.
pub const EARLIER_VERSIONS: Message = Message::new("Earlier Versions");
/// The dialog's page where no earlier version is shown.
pub const NO_EARLIER_VERSIONS: Message = Message::new("No Earlier Versions");
/// Since when versions are kept, `%s` the day and time of the oldest
/// snapshot.
pub const KEPT_FROM: Message = Message::new("Earlier versions are kept from %s.");
/// A dataset that has no snapshot: said so, and nothing promised -- a
/// machine whose backup goes to no hub takes none (Q-697).
pub const NONE_KEPT: Message = Message::new("No earlier versions have been kept here so far.");
/// A place on a file system or a dataset whose snapshots are not kept.
pub const NOT_KEPT_HERE: Message = Message::new("Earlier versions are not kept here.");
/// A place on a dataset that is not the person's own.
pub const NOT_YOURS: Message = Message::new("Earlier versions are shown only of your own files.");
/// A place that is an earlier version itself.
pub const A_VERSION_ITSELF: Message =
    Message::new("This is an earlier version. Its own earlier versions are shown where it is now.");
/// Versions not shown since they were not the person's to read when they
/// were kept, `%d` their count.
pub const WITHHELD: Message = Message::counted(
    "%d earlier version is not shown: it was not yours to read then.",
    "%d earlier versions are not shown: they were not yours to read then.",
);
/// The versions could not be read.
pub const VERSIONS_UNREAD: Message = Message::new("The earlier versions could not be read.");
/// A version's button that copies it beside the file now: no access key,
/// which every row would repeat.
pub const RESTORE: Label = Label::new("Restore");
/// [`RESTORE`]'s name for assistive technology, `%s` the day and time the
/// version was kept.
pub const RESTORE_VERSION: Message = Message::new("Restore the version of %s");
/// A version's button that puts the file now in the trash and the version
/// in its place: no access key, which every row would repeat.
pub const REPLACE: Label = Label::new("Replace");
/// [`REPLACE`]'s name for assistive technology, `%s` the day and time the
/// version was kept.
pub const REPLACE_VERSION: Message = Message::new("Replace the file now with the version of %s");
/// How many entries a folder's version held, `%d` their count.
pub const ITEMS: Message = Message::counted("%d item", "%d items");
/// The banner over an earlier version of a folder, `%s` the day and time
/// it was kept.
pub const AS_IT_WAS: Message =
    Message::new("This folder as it was on %s. Its files are read-only.");
/// What putting the file now in the trash and a version in its place is
/// called while it runs, `%s` the file's name.
pub const REPLACING: Message = Message::new("Replacing “%s” with an earlier version");

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcuts dialog";

/// The program's name, upstream's (rules §17).
pub const FILES: Message = Message::new("Files");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Access and organize files");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Files");

/// What the command line takes beside its options.
pub const OPTION_URIS: Message = Message::new("[URI…]");

/// The sidebar's item of the home folder, and the path bar's root there.
pub const HOME: Message = Message::new("Home");
/// The home item's tooltip.
pub const HOME_TOOLTIP: Message = Message::new("Open Personal Folder");
/// The sidebar's item of the recent files.
pub const RECENT: Message = Message::new("Recent");
/// The recent item's tooltip.
pub const RECENT_TOOLTIP: Message = Message::new("Recent Files");
/// The sidebar's item of the starred files.
pub const STARRED: Message = Message::new("Starred");
/// The starred item's tooltip.
pub const STARRED_TOOLTIP: Message = Message::new("Starred Files");
/// The sidebar's item of the trash.
pub const TRASH: Message = Message::new("Trash");
/// The trash item's tooltip.
pub const TRASH_TOOLTIP: Message = Message::new("Open Trash");
/// The path bar's root crumb outside the home folder: the computer's own
/// disk, as upstream's path bar names `/`.
pub const COMPUTER: Message = Message::new("Operating System");

/// The New Folder dialog's title.
pub const NEW_FOLDER: Message = Message::new("New Folder");
/// The New Folder dialog's entry.
pub const FOLDER_NAME: Message = Message::new("_Folder Name");
/// The New Folder dialog's button.
pub const CREATE: Label = Label::new("_Create");
/// The rename dialog's title, of a file.
pub const RENAME_FILE: Message = Message::new("Rename File");
/// The rename dialog's title, of a folder.
pub const RENAME_FOLDER: Message = Message::new("Rename Folder");
/// The rename dialog's entry.
pub const NEW_FILENAME: Message = Message::new("New Filename");
/// The rename dialog's button.
pub const RENAME: Label = Label::new("_Rename");

/// An empty folder.
pub const FOLDER_EMPTY: Message = Message::new("Folder is Empty");
/// An empty trash.
pub const TRASH_EMPTY: Message = Message::new("Trash is Empty");
/// The banner over a trash shown without a disk's whose trash could not be
/// read.
pub const TRASH_UNLISTED: Message =
    Message::new("A disk's trash could not be read. Its files are not shown.");
/// No starred file.
pub const NO_STARRED: Message = Message::new("No Starred Files");
/// No recent file.
pub const NO_RECENT: Message = Message::new("No Recent Files");
/// A folder being read, past a second.
pub const LOADING: Message = Message::new("Loading…");
/// A search running, past a second.
pub const SEARCHING: Message = Message::new("Searching…");

/// One file put in the trash, its toast.
pub const MOVED_TO_TRASH: Message = Message::new("“%s” moved to trash");
/// Several files put in the trash, their toast.
pub const MOVED_TO_TRASH_COUNTED: Message =
    Message::counted("%d file moved to trash", "%d files moved to trash");
/// One file unstarred, its toast.
pub const UNSTARRED: Message = Message::new("“%s” unstarred");
/// Several files unstarred, their toast.
pub const UNSTARRED_COUNTED: Message = Message::counted("%d file unstarred", "%d files unstarred");
/// A toast's button that undoes what it says.
pub const UNDO: Label = Label::new("Undo");

/// One file being copied, an operation's title.
pub const COPYING: Message = Message::new("Copying “%s” to “%s”");
/// Several files being copied, an operation's title.
pub const COPYING_COUNTED: Message =
    Message::counted("Copying %'d file to “%s”", "Copying %'d files to “%s”");
/// One file being moved, an operation's title.
pub const MOVING: Message = Message::new("Moving “%s” to “%s”");
/// Several files being moved, an operation's title.
pub const MOVING_COUNTED: Message =
    Message::counted("Moving %'d file to “%s”", "Moving %'d files to “%s”");
/// One file being put in the trash, an operation's title.
pub const TRASHING: Message = Message::new("Trashing “%s”");
/// Several files being put in the trash, an operation's title.
pub const TRASHING_COUNTED: Message = Message::counted("Trashing %'d file", "Trashing %'d files");

/// A file that could not be opened with an app.
pub const COULD_NOT_OPEN: Message = Message::new("Could Not Display “%s”");
/// A file whose type no app on the machine opens.
pub const NO_APP: Message = Message::new("There is no app installed for “%s” files");
/// A folder that could not be read.
pub const UNABLE_TO_ACCESS: Message = Message::new("Unable to access “%s”");
/// The reason for pasting into Starred.
pub const PASTE_INTO_STARRED: Message = Message::new("Cannot paste files into Starred");
/// The reason for pasting into Recent.
pub const PASTE_INTO_RECENT: Message = Message::new("Cannot paste files into Recent");
/// The reason for pasting into the trash.
pub const PASTE_INTO_TRASH: Message = Message::new("Cannot paste files into Trash");
/// The title of the operation that restores a file, `%s`, from the trash.
pub const RESTORING: Message = Message::new("Restoring “%s”");
/// The title of the operation that restores files from the trash.
pub const RESTORING_COUNTED: Message =
    Message::counted("Restoring %'d file", "Restoring %'d files");
/// The question before files are deleted for good, `%s` the one file's
/// name.
pub const PERMANENTLY_DELETE: Message = Message::new("Permanently Delete “%s”?");
/// The question before several files are deleted for good.
pub const PERMANENTLY_DELETE_COUNTED: Message = Message::counted(
    "Permanently Delete %'d Selected Item?",
    "Permanently Delete %'d Selected Items?",
);
/// What the question before a deletion says under it.
pub const CANNOT_BE_RESTORED: Message =
    Message::new("Permanently deleted items can not be restored");
/// The answer that deletes.
pub const DELETE: Label = Label::new("_Delete");
/// The answer that declines.
pub const CANCEL: Label = Label::new("_Cancel");
/// The question before the trash is emptied.
pub const EMPTY_TRASH_HEADING: Message = Message::new("Empty Trash?");
/// What it says under it.
pub const EMPTY_TRASH_BODY: Message =
    Message::new("All items in the Trash will be permanently deleted");
/// The answer that empties the trash.
pub const EMPTY_TRASH_RESPONSE: Label = Label::new("Empty _Trash");
/// The title of the operation that empties the trash.
pub const EMPTYING_TRASH: Message = Message::new("Emptying Trash");
/// The title of the operation that deletes a file, `%s`, for good.
pub const DELETING: Message = Message::new("Deleting “%s”");
/// The title of the operation that deletes files for good.
pub const DELETING_COUNTED: Message = Message::counted("Deleting %'d file", "Deleting %'d files");
/// What is said where an operation's work ended unexpectedly (R12.2).
pub const WORK_FAILED: Message = Message::new("The operation could not be finished.");

/// The section of the shortcuts dialog of actions on files.
pub const SECTION_ACTIONS: Message = Message::in_context(SHORTCUTS, "Actions");
/// The section of the shortcuts dialog of the view.
pub const SECTION_VIEW: Message = Message::in_context(SHORTCUTS, "View");
/// The section of the shortcuts dialog of selecting.
pub const SECTION_SELECT: Message = Message::in_context(SHORTCUTS, "Select");
/// The section of the shortcuts dialog of moving between folders.
pub const SECTION_NAVIGATION: Message = Message::in_context(SHORTCUTS, "Navigation");
/// The section of the shortcuts dialog of searching.
pub const SECTION_SEARCH: Message = Message::in_context(SHORTCUTS, "Search");
/// The section of the shortcuts dialog of windows.
pub const SECTION_WINDOWS: Message = Message::in_context(SHORTCUTS, "Windows & Tabs");
/// Opening the selection.
pub const SHORTCUT_OPEN: Label = Label::in_context(SHORTCUTS, "Open");
/// The context menu.
pub const SHORTCUT_CONTEXT_MENU: Label = Label::in_context(SHORTCUTS, "Open Context Menu");
/// A new folder.
pub const SHORTCUT_NEW_FOLDER: Label = Label::in_context(SHORTCUTS, "Create Folder");
/// Cutting.
pub const SHORTCUT_CUT: Label = Label::in_context(SHORTCUTS, "Cut");
/// Copying.
pub const SHORTCUT_COPY: Label = Label::in_context(SHORTCUTS, "Copy");
/// Pasting.
pub const SHORTCUT_PASTE: Label = Label::in_context(SHORTCUTS, "Paste");
/// Renaming.
pub const SHORTCUT_RENAME: Label = Label::in_context(SHORTCUTS, "Rename");
/// Undoing.
pub const SHORTCUT_UNDO: Label = Label::in_context(SHORTCUTS, "Undo");
/// Redoing.
pub const SHORTCUT_REDO: Label = Label::in_context(SHORTCUTS, "Redo");
/// Putting in the trash.
pub const SHORTCUT_TRASH: Label = Label::in_context(SHORTCUTS, "Move to Trash");
/// The list view.
pub const SHORTCUT_LIST: Label = Label::in_context(SHORTCUTS, "List View");
/// The grid view.
pub const SHORTCUT_GRID: Label = Label::in_context(SHORTCUTS, "Grid View");
/// Reading the folder again.
pub const SHORTCUT_REFRESH: Label = Label::in_context(SHORTCUTS, "Refresh View");
/// Hidden files.
pub const SHORTCUT_HIDDEN: Label = Label::in_context(SHORTCUTS, "Show/Hide Hidden Files");
/// The sidebar.
pub const SHORTCUT_SIDEBAR: Label = Label::in_context(SHORTCUTS, "Show/Hide Sidebar");
/// Selecting all.
pub const SHORTCUT_SELECT_ALL: Label = Label::in_context(SHORTCUTS, "Select All");
/// Back.
pub const SHORTCUT_BACK: Label = Label::in_context(SHORTCUTS, "Go Back");
/// Forward.
pub const SHORTCUT_FORWARD: Label = Label::in_context(SHORTCUTS, "Go Forward");
/// Up.
pub const SHORTCUT_UP: Label = Label::in_context(SHORTCUTS, "Go Up");
/// Home.
pub const SHORTCUT_HOME: Label = Label::in_context(SHORTCUTS, "Go to Home Folder");
/// The location entry.
pub const SHORTCUT_LOCATION: Label = Label::in_context(SHORTCUTS, "Enter Location");
/// The location entry at the root.
pub const SHORTCUT_ROOT: Label = Label::in_context(SHORTCUTS, "Location Bar With Root Location");
/// The location entry at home.
pub const SHORTCUT_TILDE: Label = Label::in_context(SHORTCUTS, "Location Bar With Home Location");
/// Searching the folder.
pub const SHORTCUT_SEARCH: Label = Label::in_context(SHORTCUTS, "Search Current Folder");
/// A new window.
pub const SHORTCUT_NEW_WINDOW: Label = Label::in_context(SHORTCUTS, "New Window");
/// Opening the selected folders in tabs of their own.
pub const SHORTCUT_OPEN_IN_NEW_TAB: Label = Label::in_context(SHORTCUTS, "Open in New Tab");
/// Opening the selected folders in windows of their own.
pub const SHORTCUT_OPEN_IN_NEW_WINDOW: Label = Label::in_context(SHORTCUTS, "Open in New Window");
/// A new tab.
pub const SHORTCUT_NEW_TAB: Label = Label::in_context(SHORTCUTS, "New Tab");
/// The overview of every tab.
pub const SHORTCUT_ALL_TABS: Label = Label::in_context(SHORTCUTS, "Show All Tabs");
/// The tab closed last opened again.
pub const SHORTCUT_RESTORE_TAB: Label = Label::in_context(SHORTCUTS, "Restore Closed Tab");
/// The tab before the one shown.
pub const SHORTCUT_PREVIOUS_TAB: Label = Label::in_context(SHORTCUTS, "Go to Previous Tab");
/// The tab after the one shown.
pub const SHORTCUT_NEXT_TAB: Label = Label::in_context(SHORTCUTS, "Go to Next Tab");
/// A tab by its number.
pub const SHORTCUT_OPEN_TAB: Label = Label::in_context(SHORTCUTS, "Open Tab");
/// The tab shown moved one place towards the start.
pub const SHORTCUT_MOVE_TAB_LEFT: Label = Label::in_context(SHORTCUTS, "Move Tab Left");
/// The tab shown moved one place towards the end.
pub const SHORTCUT_MOVE_TAB_RIGHT: Label = Label::in_context(SHORTCUTS, "Move Tab Right");

/// The question before more tabs and windows than a few are opened at once.
pub const OPEN_ALL_QUESTION: Message = Message::new("Are you sure you want to open all files?");
/// What it says under it where only tabs open.
pub const OPEN_TABS: Message = Message::counted(
    "This will open %d separate tab.",
    "This will open %d separate tabs.",
);
/// What it says under it where only windows open.
pub const OPEN_WINDOWS: Message = Message::counted(
    "This will open %d separate window.",
    "This will open %d separate windows.",
);
/// What it says under it where tabs and windows open.
pub const OPEN_TABS_AND_WINDOWS: Message = Message::counted(
    "This will open %d separate tab and window.",
    "This will open %d separate tabs and windows.",
);
/// The answer that opens them all.
pub const OPEN_ALL: Label = Label::new("_Open All");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 10] = [
    ABOUT,
    CANCEL,
    UNDO,
    CREATE,
    RENAME,
    DELETE,
    EMPTY_TRASH_RESPONSE,
    RESTORE,
    REPLACE,
    OPEN_ALL,
];

/// Every message of the program's own code, for the template.
#[must_use]
pub fn all() -> Vec<Message> {
    [places(), states(), work(), tabs(), versions(), shortcuts()].concat()
}

/// The program's names and its places.
fn places() -> Vec<Message> {
    vec![
        FILES,
        SUMMARY,
        ABOUT.message(),
        OPTION_URIS,
        HOME,
        HOME_TOOLTIP,
        RECENT,
        RECENT_TOOLTIP,
        STARRED,
        STARRED_TOOLTIP,
        TRASH,
        TRASH_TOOLTIP,
        COMPUTER,
        NEW_FOLDER,
        FOLDER_NAME,
        CREATE.message(),
        RENAME_FILE,
        RENAME_FOLDER,
        NEW_FILENAME,
        RENAME.message(),
    ]
}

/// What a view says of itself.
fn states() -> Vec<Message> {
    vec![
        FOLDER_EMPTY,
        TRASH_EMPTY,
        TRASH_UNLISTED,
        NO_STARRED,
        NO_RECENT,
        LOADING,
        SEARCHING,
    ]
}

/// What the work says, and how it fails.
fn work() -> Vec<Message> {
    vec![
        MOVED_TO_TRASH,
        MOVED_TO_TRASH_COUNTED,
        UNSTARRED,
        UNSTARRED_COUNTED,
        UNDO.message(),
        COPYING,
        COPYING_COUNTED,
        MOVING,
        MOVING_COUNTED,
        TRASHING,
        TRASHING_COUNTED,
        COULD_NOT_OPEN,
        NO_APP,
        UNABLE_TO_ACCESS,
        PASTE_INTO_STARRED,
        PASTE_INTO_RECENT,
        PASTE_INTO_TRASH,
        RESTORING,
        RESTORING_COUNTED,
        WORK_FAILED,
        PERMANENTLY_DELETE,
        PERMANENTLY_DELETE_COUNTED,
        CANNOT_BE_RESTORED,
        DELETE.message(),
        CANCEL.message(),
        EMPTY_TRASH_HEADING,
        EMPTY_TRASH_BODY,
        EMPTY_TRASH_RESPONSE.message(),
        EMPTYING_TRASH,
        DELETING,
        DELETING_COUNTED,
        MORE_ACTIONS,
        COULD_NOT_RUN,
    ]
}

/// What opening several folders and files at once asks.
fn tabs() -> Vec<Message> {
    vec![
        OPEN_ALL_QUESTION,
        OPEN_TABS,
        OPEN_WINDOWS,
        OPEN_TABS_AND_WINDOWS,
        OPEN_ALL.message(),
    ]
}

/// What the earlier versions say.
fn versions() -> Vec<Message> {
    vec![
        EARLIER_VERSIONS,
        NO_EARLIER_VERSIONS,
        KEPT_FROM,
        NONE_KEPT,
        NOT_KEPT_HERE,
        NOT_YOURS,
        A_VERSION_ITSELF,
        WITHHELD,
        VERSIONS_UNREAD,
        RESTORE.message(),
        RESTORE_VERSION,
        REPLACE.message(),
        REPLACE_VERSION,
        ITEMS,
        AS_IT_WAS,
        REPLACING,
    ]
}

/// The shortcuts dialog's sections and titles.
fn shortcuts() -> Vec<Message> {
    vec![
        SECTION_ACTIONS,
        SECTION_VIEW,
        SECTION_SELECT,
        SECTION_NAVIGATION,
        SECTION_SEARCH,
        SECTION_WINDOWS,
        SHORTCUT_OPEN.message(),
        SHORTCUT_CONTEXT_MENU.message(),
        SHORTCUT_NEW_FOLDER.message(),
        SHORTCUT_CUT.message(),
        SHORTCUT_COPY.message(),
        SHORTCUT_PASTE.message(),
        SHORTCUT_RENAME.message(),
        SHORTCUT_UNDO.message(),
        SHORTCUT_REDO.message(),
        SHORTCUT_TRASH.message(),
        SHORTCUT_LIST.message(),
        SHORTCUT_GRID.message(),
        SHORTCUT_REFRESH.message(),
        SHORTCUT_HIDDEN.message(),
        SHORTCUT_SIDEBAR.message(),
        SHORTCUT_SELECT_ALL.message(),
        SHORTCUT_BACK.message(),
        SHORTCUT_FORWARD.message(),
        SHORTCUT_UP.message(),
        SHORTCUT_HOME.message(),
        SHORTCUT_LOCATION.message(),
        SHORTCUT_ROOT.message(),
        SHORTCUT_TILDE.message(),
        SHORTCUT_SEARCH.message(),
        SHORTCUT_NEW_WINDOW.message(),
        SHORTCUT_OPEN_IN_NEW_TAB.message(),
        SHORTCUT_OPEN_IN_NEW_WINDOW.message(),
        SHORTCUT_NEW_TAB.message(),
        SHORTCUT_ALL_TABS.message(),
        SHORTCUT_RESTORE_TAB.message(),
        SHORTCUT_PREVIOUS_TAB.message(),
        SHORTCUT_NEXT_TAB.message(),
        SHORTCUT_OPEN_TAB.message(),
        SHORTCUT_MOVE_TAB_LEFT.message(),
        SHORTCUT_MOVE_TAB_RIGHT.message(),
    ]
}

/// A message without arguments, in the user's language.
#[must_use]
pub fn translated(message: Message) -> String {
    filled(message, &[])
}

/// A message in the user's language, its placeholders filled by
/// `arguments`: looked up by its context in the program's domain.
#[must_use]
pub fn filled(message: Message, arguments: &[&str]) -> String {
    atomos_gettext::filled(&translation::message(DOMAIN, &message), arguments)
}

/// A text of the model's in the user's language, filled by its
/// arguments.
#[must_use]
pub fn said(text: &Text) -> String {
    atomos_gettext::filled(
        &translation::message(DOMAIN, &text.message),
        &text.arguments,
    )
}

/// A plural message in the user's language, its form chosen by `count`,
/// which fills its first number, the rest after it.
#[must_use]
pub fn counted(message: Message, count: u64, rest: &[&str]) -> String {
    // The count in the locale's digit groups (CONTRIBUTING §5d rule 54).
    let count_text = Count(count).written(&atomos_desktop_kit::numbers::notation());
    let mut arguments = vec![count_text.as_str()];
    arguments.extend_from_slice(rest);
    atomos_gettext::filled(&translation::counted(DOMAIN, &message, count), &arguments)
}

/// What a message's placeholders stand for, said to its translator in the
/// template, for the messages that have any.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        MOVED_TO_TRASH | UNSTARRED => {
            Some("Translators: only one item has been changed and %s is its name.")
        }
        MOVED_TO_TRASH_COUNTED
        | UNSTARRED_COUNTED
        | TRASHING_COUNTED
        | RESTORING_COUNTED
        | DELETING_COUNTED
        | PERMANENTLY_DELETE_COUNTED => Some("Translators: %d is a number of files."),
        COPYING | MOVING => Some(
            "Translators: the first %s is the name of a file, the second the name of the folder it goes to.",
        ),
        COPYING_COUNTED | MOVING_COUNTED => {
            Some("Translators: %d is a number of files, %s the name of the folder they go to.")
        }
        TRASHING | RESTORING | DELETING | PERMANENTLY_DELETE | COULD_NOT_OPEN
        | UNABLE_TO_ACCESS | REPLACING => Some("Translators: %s is the name of a file or folder."),
        NO_APP => Some("Translators: %s is a type of file, such as PNG image."),
        KEPT_FROM | AS_IT_WAS | RESTORE_VERSION | REPLACE_VERSION => {
            Some("Translators: %s is a day and a time, such as Thursday, 24 December 2026, 02:00.")
        }
        WITHHELD => Some("Translators: %d is a number of earlier versions of a file."),
        OPEN_TABS | OPEN_WINDOWS | OPEN_TABS_AND_WINDOWS => {
            Some("Translators: %d is the number of tabs and windows that would open.")
        }
        ITEMS => Some("Translators: %d is a number of files and folders in a folder."),
        COULD_NOT_RUN => {
            Some("Translators: %s is what an app offers to do with files, such as Open in Console.")
        }
        _ => None,
    }
}
