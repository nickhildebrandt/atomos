// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as File Roller
//! 44.8 wrote it (`src/*.c`, `src/ui/help-overlay.ui`) or as the port adds
//! it, and the one way a message is translated: looked up in the program's
//! domain, then filled.
//!
//! The engine has no text of its own: its errors are values
//! ([`atomos_archive_manager_model::error::Error`]), which [`failure`] words
//! here. The messages of the interface definitions are in `data/ui/`.
//!
//! Every placeholder is upstream's `printf` style (`%s`, `%d`), which
//! [`atomos_gettext::filled`] fills, the desktop's one way; a message with a
//! placeholder says to its translator what the placeholder stands for
//! ([`note`]).

use atomos_archive::name::Refusal;
use atomos_archive_manager_model::error::Error;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_quantity_notation::{Rounding, Stored};

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-archive-manager";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcut window";

/// The program's name, upstream's generic name (rules §17).
pub const ARCHIVE_MANAGER: Message = Message::new("Archive Manager");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Create and modify an archive");
/// The primary menu's item that shows the about dialog: upstream's
/// "_About File Roller" with the program's generic name.
pub const ABOUT: Label = Label::new("_About Archive Manager");

/// The option `--add-to`.
pub const OPTION_ADD_TO: Message =
    Message::new("Add files to the specified archive and quit the program");
/// The argument of `--add-to`.
pub const OPTION_ARCHIVE: Message = Message::new("ARCHIVE");
/// The option `--add`.
pub const OPTION_ADD: Message =
    Message::new("Add files asking the name of the archive and quit the program");
/// The option `--extract-to`.
pub const OPTION_EXTRACT_TO: Message =
    Message::new("Extract archives to the specified folder and quit the program");
/// The argument of `--extract-to` and `--default-dir`.
pub const OPTION_FOLDER: Message = Message::new("FOLDER");
/// The option `--extract`.
pub const OPTION_EXTRACT: Message =
    Message::new("Extract archives asking the destination folder and quit the program");
/// The option `--extract-here`.
pub const OPTION_EXTRACT_HERE: Message =
    Message::new("Extract the contents of the archives in the archive folder and quit the program");
/// The option `--default-dir`.
pub const OPTION_DEFAULT_DIR: Message = Message::new(
    "Default folder to use for the \u{201c}--add\u{201d} and \u{201c}--extract\u{201d} commands",
);
/// The option `--force`.
pub const OPTION_FORCE: Message =
    Message::new("Create destination folder without asking confirmation");
/// The option `--notify`.
pub const OPTION_NOTIFY: Message =
    Message::new("Use the notification system to notify the operation completion");

/// What the window says while it opens an archive, `%s` its name.
pub const LOADING: Message = Message::new("Loading \u{201c}%s\u{201d}");
/// While it extracts.
pub const EXTRACTING: Message = Message::new("Extracting the files from \u{201c}%s\u{201d}");
/// While it adds.
pub const ADDING: Message = Message::new("Adding the files to \u{201c}%s\u{201d}");
/// While it deletes.
pub const DELETING: Message = Message::new("Deleting the files from \u{201c}%s\u{201d}");
/// While it renames.
pub const RENAMING: Message = Message::new("Renaming the files in \u{201c}%s\u{201d}");
/// While it saves under another name or type.
pub const SAVING: Message = Message::new("Saving \u{201c}%s\u{201d}");
/// While it tests.
pub const TESTING: Message = Message::new("Testing \u{201c}%s\u{201d}");
/// While it creates.
pub const CREATING: Message = Message::new("Creating \u{201c}%s\u{201d}");
/// Before the files to add are known.
pub const GETTING_FILE_LIST: Message = Message::new("Getting the file list");

/// The extraction's end.
pub const EXTRACTED: Message = Message::new("Extraction completed successfully");
/// Showing the extracted files.
pub const SHOW_FILES: Label = Label::new("_Show the Files");
/// A new archive's end, `%s` its name.
pub const CREATED: Message = Message::new("\u{201c}%s\u{201d} created successfully");
/// Closing an alert.
pub const CLOSE: Label = Label::new("_Close");
/// Cancelling a dialog.
pub const CANCEL: Label = Label::new("_Cancel");

/// The heading of a failed opening, `%s` the archive's name.
pub const COULD_NOT_OPEN: Message = Message::new("Could not open \u{201c}%s\u{201d}");
/// Of a failed creation.
pub const COULD_NOT_CREATE: Message = Message::new("Could not create the archive");
/// Of a failed extraction.
pub const EXTRACTING_FAILED: Message = Message::new("An error occurred while extracting files.");
/// Of a failed addition.
pub const ADDING_FAILED: Message = Message::new("Could not add the files to the archive");
/// Of a failed deletion.
pub const DELETING_FAILED: Message =
    Message::new("An error occurred while deleting files from the archive.");
/// Of a failed test.
pub const TESTING_FAILED: Message = Message::new("An error occurred while testing archive.");
/// Of a failed save, `%s` the new archive's name.
pub const SAVING_FAILED: Message = Message::new("Could not save the archive \u{201c}%s\u{201d}");
/// Of a failed rename of a file.
pub const RENAMING_FILE_FAILED: Message = Message::new("Could not rename the file");
/// Of a failed rename of a folder.
pub const RENAMING_FOLDER_FAILED: Message = Message::new("Could not rename the folder");
/// Of an operation that could not start.
pub const NOT_PERFORMED: Message = Message::new("Could not perform the operation");
/// Of an extraction that could not start.
pub const EXTRACTION_NOT_PERFORMED: Message = Message::new("Extraction not performed");

/// A type the engine does not read or write.
pub const NOT_SUPPORTED: Message = Message::new("Archive type not supported.");
/// A type the engine does not change.
pub const NOT_MODIFIABLE: Message = Message::new("This archive type cannot be modified");
/// The archive among the files to add.
pub const ADDED_TO_ITSELF: Message = Message::new("You can\u{2019}t add an archive to itself.");
/// Missing permissions.
pub const NO_PERMISSION: Message = Message::new("You don\u{2019}t have the right permissions.");
/// A new archive's name left empty.
pub const NAME_MISSING: Message = Message::new("You have to specify an archive name.");
/// A folder that may not hold a new archive.
pub const NO_PERMISSION_TO_CREATE: Message =
    Message::new("You don\u{2019}t have permission to create an archive in this folder");
/// A new name left empty.
pub const NAME_VOID: Message = Message::new("New name is void, please type a name.");
/// A new name that is the old one.
pub const NAME_SAME: Message =
    Message::new("New name is the same as old one, please type other name.");
/// A new name with characters a name cannot have, `%s` the name and `%s`
/// the characters.
pub const NAME_INVALID: Message = Message::new(
    "Name \u{201c}%s\u{201d} is not valid because it contains at least one of the following characters: %s, please type other name.",
);
/// A new name a file has, `%s` the name and `%s` the request below.
pub const FILE_EXISTS: Message =
    Message::new("A file named \u{201c}%s\u{201d} already exists.\n\n%s");
/// A new name a folder has.
pub const FOLDER_EXISTS: Message =
    Message::new("A folder named \u{201c}%s\u{201d} already exists.\n\n%s");
/// What to do about a taken name.
pub const USE_DIFFERENT_NAME: Message = Message::new("Please use a different name.");
/// A new archive's name a file has, `%s` the name.
pub const REPLACE_ARCHIVE: Message =
    Message::new("A file named \u{201c}%s\u{201d} already exists.  Do you want to replace it?");
/// What replacing it means, `%s` the folder.
pub const REPLACE_ARCHIVE_DETAIL: Message = Message::new(
    "The file already exists in \u{201c}%s\u{201d}.  Replacing it will overwrite its contents.",
);
/// Replacing.
pub const REPLACE: Label = Label::new("_Replace");
/// An extraction's question of a file there, `%s` the file's name.
pub const REPLACE_FILE: Message = Message::new("Replace file \u{201c}%s\u{201d}?");
/// Its detail, `%s` the folder.
pub const REPLACE_FILE_DETAIL: Message =
    Message::new("Another file with the same name already exists in \u{201c}%s\u{201d}.");
/// Replacing every file there.
pub const REPLACE_ALL: Label = Label::new("Replace _All");
/// Replacing none.
pub const REPLACE_NOTHING: Label = Label::new("Replace _Nothing");
/// Skipping this one.
pub const SKIP: Label = Label::new("_Skip");
/// A destination folder that is not there, `%s` the folder.
pub const CREATE_DESTINATION: Message = Message::new(
    "Destination folder \u{201c}%s\u{201d} does not exist.\n\nDo you want to create it?",
);
/// Making it.
pub const CREATE_FOLDER: Label = Label::new("Create _Folder");
/// A destination folder that could not be made, `%s` the reason.
pub const DESTINATION_UNMADE: Message =
    Message::new("Could not create the destination folder: %s.");
/// The heading of the test's result.
pub const TEST_RESULT: Message = Message::new("Test Result");
/// A test that found nothing wrong (new in the port: upstream showed the
/// archiver program's output).
pub const TEST_PASSED: Message = Message::new("No errors were found in the archive.");
/// The title of the rename dialog.
pub const RENAME: Message = Message::new("Rename");
/// The new name of a file.
pub const NEW_FILE_NAME: Message = Message::new("_New file name:");
/// The new name of a folder.
pub const NEW_FOLDER_NAME: Message = Message::new("_New folder name:");
/// Renaming.
pub const RENAME_RESPONSE: Label = Label::new("_Rename");
/// The title of the save dialog.
pub const SAVE: Message = Message::new("Save");
/// The title of the open dialog.
pub const OPEN: Message = Message::in_context("Window title", "Open");
/// The filter of every archive type the program reads.
pub const ALL_ARCHIVES: Message = Message::new("All archives");
/// The filter of every file.
pub const ALL_FILES: Message = Message::new("All files");
/// The type of a folder in the list.
pub const FOLDER: Message = Message::new("Folder");
/// The window's title of a read-only archive, after its name.
pub const READ_ONLY: Message = Message::new("[read only]");

/// The title of the sidebar's section of the archive's folders.
pub const FOLDERS: Message = Message::new("Folders");
/// The heading of an operation that failed for a reason upstream had no
/// words for.
pub const OPERATION_FAILED: Message = Message::new("An error occurred.");
/// The title of the file chooser of files to add.
pub const ADD_FILES_TITLE: Message = Message::in_context("Window title", "Add");
/// A new archive's name, before the person gives it one.
pub const NEW_ARCHIVE_NAME: Message = Message::new("New Archive");
/// The title of the new archive's folder chooser.
pub const NEW_ARCHIVE_TITLE: Message = Message::in_context("Window title", "New Archive");
/// Opening a new archive.
pub const OPEN_ARCHIVE: Label = Label::new("_Open the Archive");
/// An archive that is not there.
pub const ARCHIVE_NOT_FOUND: Message = Message::new("Archive not found");
/// The banner of entries whose names were refused (new in the port:
/// upstream extracted some and silently dropped others), `%d` their count.
pub const REFUSED: Message = Message::counted(
    "%d entry has a name that leads outside the archive and is left out",
    "%d entries have names that lead outside the archive and are left out",
);
/// Entries the extraction skipped (new in the port), `%d` their count.
pub const SKIPPED: Message =
    Message::counted("%d file was not extracted", "%d files were not extracted");
/// A damaged archive (new in the port: upstream showed libarchive's or the
/// program's own words).
pub const DAMAGED: Message = Message::new("The archive is damaged.");
/// An encrypted entry (new in the port: encryption is not supported), `%s`
/// its name.
pub const ENCRYPTED: Message =
    Message::new("\u{201c}%s\u{201d} is encrypted, which is not supported.");
/// Too many entries (new in the port), `%d` the limit.
pub const TOO_MANY_ENTRIES: Message = Message::new("The archive holds more than %d entries.");
/// A file that could not be written (new in the port), `%s` its path.
pub const UNWRITABLE: Message = Message::new("\u{201c}%s\u{201d} could not be written.");
/// A file not written for a full disk or quota (new in the port), `%s`
/// its path.
pub const DISK_FULL: Message =
    Message::new("\u{201c}%s\u{201d} could not be written: the disk is full.");
/// A file not written for a read-only file system (new in the port), `%s`
/// its path.
pub const READ_ONLY_DISK: Message =
    Message::new("\u{201c}%s\u{201d} could not be written: the disk is read-only.");
/// A file that could not be read (new in the port), `%s` its path.
pub const UNREADABLE: Message = Message::new("\u{201c}%s\u{201d} could not be read.");
/// A file that changed while it was added (new in the port), `%s` its path.
pub const CHANGED: Message = Message::new("\u{201c}%s\u{201d} changed while it was read.");
/// Too little space (new in the port), `%s` what is needed and `%s` what
/// there is.
pub const NO_SPACE: Message =
    Message::new("There is not enough free space: %s are needed, %s are free.");
/// A type that holds one file (new in the port).
pub const SINGLE_FILE: Message = Message::new("This archive type holds exactly one file.");
/// A name that is taken in the archive (new in the port), `%s` the name.
pub const NAME_TAKEN: Message = Message::new("\u{201c}%s\u{201d} is already in the archive.");
/// An archive holding refused names, which a change would lose (new in
/// the port).
pub const HAS_REFUSED: Message =
    Message::new("The archive holds entries whose names were refused, and is not changed.");
/// A name an archive cannot hold (new in the port), `%s` the name.
pub const NAME_REFUSED: Message =
    Message::new("\u{201c}%s\u{201d} cannot be a name in this archive.");
/// A member could not be opened in an application (new in the port).
pub const UNLAUNCHED: Message = Message::new("The file could not be opened");
/// A member that is a symbolic link, never handed to an application in
/// place of what it names (new in the port), `%s` its name.
pub const MEMBER_IS_LINK: Message =
    Message::new("\u{201c}%s\u{201d} is a link; extract it to see where it points.");
/// A member that is no regular file (new in the port), `%s` its name.
pub const MEMBER_NOT_FILE: Message =
    Message::new("\u{201c}%s\u{201d} is not a file; extract it to see what it is.");

/// The shortcuts dialog's sections and titles (`src/ui/help-overlay.ui`),
/// after the kit's common rows: the archive's section.
pub const SECTION_ARCHIVE: Message = Message::in_context(SHORTCUTS, "Archive");
/// A new archive.
pub const SHORTCUT_NEW: Label = Label::in_context(SHORTCUTS, "Create new archive");
/// Opening an archive.
pub const SHORTCUT_OPEN: Label = Label::in_context(SHORTCUTS, "Open an archive");
/// Extracting.
pub const SHORTCUT_EXTRACT: Label = Label::in_context(SHORTCUTS, "Extract files from the archive");
/// Adding.
pub const SHORTCUT_ADD: Label = Label::in_context(SHORTCUTS, "Add files to the archive");
/// Saving as.
pub const SHORTCUT_SAVE_AS: Label = Label::in_context(SHORTCUTS, "Save with another name");
/// Properties.
pub const SHORTCUT_PROPERTIES: Label = Label::in_context(SHORTCUTS, "View archive properties");
/// Renaming.
pub const SHORTCUT_RENAME: Label =
    Label::in_context(SHORTCUTS, "Rename file or folder in an archive");
/// The view's section.
pub const SECTION_VIEW: Message = Message::in_context(SHORTCUTS, "View");
/// The sidebar.
pub const SHORTCUT_SIDEBAR: Label = Label::in_context(
    SHORTCUTS,
    "Display the tree view of the folders in the side pane",
);
/// Every file.
pub const SHORTCUT_FLAT: Label = Label::in_context(
    SHORTCUTS,
    "View the content of an archive as a list of files",
);
/// The folders.
pub const SHORTCUT_AS_FOLDER: Label = Label::in_context(
    SHORTCUTS,
    "View the content of an archive as a folder structure",
);
/// Reloading.
pub const SHORTCUT_RELOAD: Label = Label::in_context(SHORTCUTS, "Refresh");
/// The location.
pub const SHORTCUT_LOCATION: Label = Label::in_context(SHORTCUTS, "Focus the location");
/// Going back, as the location bar's button says it.
pub const SHORTCUT_BACK: Label = Label::new("Back");
/// Going forward.
pub const SHORTCUT_FORWARD: Label = Label::new("Forward");
/// Going up.
pub const SHORTCUT_UP: Label = Label::new("Up");
/// Going to the archive's top.
pub const SHORTCUT_HOME: Label = Label::new("Home");
/// The common section.
pub const SECTION_COMMON: Message = Message::in_context(SHORTCUTS, "Common");
/// Finding.
pub const SHORTCUT_FIND: Label = Label::in_context(SHORTCUTS, "Find");
/// Selecting all.
pub const SHORTCUT_SELECT_ALL: Label = Label::in_context(SHORTCUTS, "Select all");
/// Selecting none.
pub const SHORTCUT_DESELECT_ALL: Label = Label::in_context(SHORTCUTS, "Deselect all");
/// Deleting.
pub const SHORTCUT_DELETE: Label =
    Label::in_context(SHORTCUTS, "Delete files or folders from an archive");
/// Hidden files, as GNOME Files's shortcuts dialog says it.
pub const SHORTCUT_HIDDEN: Label = Label::in_context(SHORTCUTS, "Show or hide hidden files");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 11] = [
    ABOUT,
    CANCEL,
    REPLACE,
    CLOSE,
    CREATE_FOLDER,
    RENAME_RESPONSE,
    REPLACE_ALL,
    REPLACE_NOTHING,
    SKIP,
    SHOW_FILES,
    OPEN_ARCHIVE,
];

/// Every message of this module, for the translation template.
#[must_use]
pub fn all() -> Vec<Message> {
    [operations(), outcomes(), shortcuts()].concat()
}

/// The program's names, its options, and what it says while it works.
fn operations() -> Vec<Message> {
    vec![
        ARCHIVE_MANAGER,
        SUMMARY,
        ABOUT.message(),
        OPTION_ADD_TO,
        OPTION_ARCHIVE,
        OPTION_ADD,
        OPTION_EXTRACT_TO,
        OPTION_FOLDER,
        OPTION_EXTRACT,
        OPTION_EXTRACT_HERE,
        OPTION_DEFAULT_DIR,
        OPTION_FORCE,
        OPTION_NOTIFY,
        LOADING,
        EXTRACTING,
        ADDING,
        DELETING,
        RENAMING,
        SAVING,
        TESTING,
        CREATING,
        GETTING_FILE_LIST,
        EXTRACTED,
        SHOW_FILES.message(),
        CREATED,
        CLOSE.message(),
        CANCEL.message(),
    ]
}

/// What the program says when an operation ends, and what it asks.
fn outcomes() -> Vec<Message> {
    vec![
        COULD_NOT_OPEN,
        COULD_NOT_CREATE,
        EXTRACTING_FAILED,
        ADDING_FAILED,
        DELETING_FAILED,
        TESTING_FAILED,
        SAVING_FAILED,
        RENAMING_FILE_FAILED,
        RENAMING_FOLDER_FAILED,
        NOT_PERFORMED,
        EXTRACTION_NOT_PERFORMED,
        NOT_SUPPORTED,
        NOT_MODIFIABLE,
        ADDED_TO_ITSELF,
        NO_PERMISSION,
        NAME_MISSING,
        NO_PERMISSION_TO_CREATE,
        NAME_VOID,
        NAME_SAME,
        NAME_INVALID,
        FILE_EXISTS,
        FOLDER_EXISTS,
        USE_DIFFERENT_NAME,
        REPLACE_ARCHIVE,
        REPLACE_ARCHIVE_DETAIL,
        REPLACE.message(),
        REPLACE_FILE,
        REPLACE_FILE_DETAIL,
        REPLACE_ALL.message(),
        REPLACE_NOTHING.message(),
        SKIP.message(),
        CREATE_DESTINATION,
        CREATE_FOLDER.message(),
        DESTINATION_UNMADE,
        TEST_RESULT,
        TEST_PASSED,
        RENAME,
        NEW_FILE_NAME,
        NEW_FOLDER_NAME,
        RENAME_RESPONSE.message(),
        SAVE,
        OPEN,
        ALL_ARCHIVES,
        ALL_FILES,
        FOLDER,
        READ_ONLY,
        REFUSED,
        SKIPPED,
        DAMAGED,
        ENCRYPTED,
        TOO_MANY_ENTRIES,
        UNWRITABLE,
        DISK_FULL,
        READ_ONLY_DISK,
        UNREADABLE,
        CHANGED,
        NO_SPACE,
        SINGLE_FILE,
        NAME_TAKEN,
        HAS_REFUSED,
        NAME_REFUSED,
        UNLAUNCHED,
        MEMBER_IS_LINK,
        MEMBER_NOT_FILE,
        FOLDERS,
        OPERATION_FAILED,
        ADD_FILES_TITLE,
        NEW_ARCHIVE_NAME,
        NEW_ARCHIVE_TITLE,
        OPEN_ARCHIVE.message(),
        ARCHIVE_NOT_FOUND,
    ]
}

/// The sections and titles of the keyboard shortcuts.
fn shortcuts() -> Vec<Message> {
    vec![
        SECTION_ARCHIVE,
        SHORTCUT_NEW.message(),
        SHORTCUT_OPEN.message(),
        SHORTCUT_EXTRACT.message(),
        SHORTCUT_ADD.message(),
        SHORTCUT_SAVE_AS.message(),
        SHORTCUT_PROPERTIES.message(),
        SHORTCUT_RENAME.message(),
        SECTION_VIEW,
        SHORTCUT_SIDEBAR.message(),
        SHORTCUT_FLAT.message(),
        SHORTCUT_AS_FOLDER.message(),
        SHORTCUT_HIDDEN.message(),
        SHORTCUT_RELOAD.message(),
        SHORTCUT_LOCATION.message(),
        SHORTCUT_BACK.message(),
        SHORTCUT_FORWARD.message(),
        SHORTCUT_UP.message(),
        SHORTCUT_HOME.message(),
        SECTION_COMMON,
        SHORTCUT_FIND.message(),
        SHORTCUT_SELECT_ALL.message(),
        SHORTCUT_DESELECT_ALL.message(),
        SHORTCUT_DELETE.message(),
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

/// A plural message in the user's language, its form chosen by `count`,
/// which fills its `%d`.
#[must_use]
pub fn counted(message: Message, count: u64) -> String {
    atomos_gettext::filled(
        &translation::counted(DOMAIN, &message, count),
        &[count.to_string()],
    )
}

/// What a message's placeholders stand for, said to its translator in the
/// template, for the messages that have any.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        LOADING | EXTRACTING | ADDING | DELETING | RENAMING | SAVING | TESTING | CREATING
        | CREATED | COULD_NOT_OPEN | SAVING_FAILED => {
            Some("Translators: %s is the name of an archive, such as photos.zip.")
        }
        REPLACE_FILE | FILE_EXISTS | FOLDER_EXISTS | REPLACE_ARCHIVE | NAME_TAKEN
        | NAME_REFUSED | ENCRYPTED | MEMBER_IS_LINK | MEMBER_NOT_FILE => {
            Some("Translators: %s is the name of a file.")
        }
        REPLACE_FILE_DETAIL | REPLACE_ARCHIVE_DETAIL | CREATE_DESTINATION => {
            Some("Translators: %s is the name of a folder.")
        }
        UNWRITABLE | DISK_FULL | READ_ONLY_DISK | UNREADABLE | CHANGED => {
            Some("Translators: %s is the path of a file.")
        }
        NO_SPACE => Some(
            "Translators: the first %s is the size the files need, the second the size free, such as 1.2 GB.",
        ),
        REFUSED | SKIPPED | TOO_MANY_ENTRIES => Some("Translators: %d is a number of entries."),
        NAME_INVALID => Some(
            "Translators: the first %s is the name typed, the second the characters it may not hold.",
        ),
        DESTINATION_UNMADE => Some("Translators: %s is the reason, as the system says it."),
        _ => None,
    }
}

/// What the person reads of an engine's failure: its reason in words, the
/// heading being the operation's. The person reads the names of their own
/// files and entries, which the engine's errors hold as fields and their
/// texts never format: these words are shown, never said to the journal
/// (CONTRIBUTING §12d).
#[must_use]
pub fn failure(error: &Error) -> String {
    let path = |path: &std::path::Path| path.display().to_string();
    match error {
        Error::Cancelled => String::new(),
        Error::Open {
            path: place,
            source,
        } => match source.kind() {
            std::io::ErrorKind::NotFound => translated(ARCHIVE_NOT_FOUND),
            std::io::ErrorKind::PermissionDenied => translated(NO_PERMISSION),
            _ => filled(UNREADABLE, &[&path(place)]),
        },
        Error::Unsupported => translated(NOT_SUPPORTED),
        // A reader that failed -- ended by its limits or its filter, silent
        // past its deadline, out of turn -- failed on what the archive
        // holds, as far as the person can tell: the archive is told as
        // damaged, and the journal keeps how the reader failed.
        Error::Damaged { .. } | Error::Reader { .. } => translated(DAMAGED),
        Error::Encrypted { entry } => filled(ENCRYPTED, &[entry]),
        // An archive whose names are encrypted is said as an entry is, by
        // its file's name: what the person sees of it.
        Error::NamesEncrypted { path: place } => filled(
            ENCRYPTED,
            &[&place
                .file_name()
                .map_or_else(|| path(place), |name| name.to_string_lossy().into_owned())],
        ),
        // The folders an archive's names make are entries of its listing,
        // bounded by the same limit.
        Error::TooManyEntries { limit } | Error::TooManyFolders { limit } => {
            filled(TOO_MANY_ENTRIES, &[&limit.to_string()])
        }
        // What the system said decides what the person can do: free some
        // space, write elsewhere, or ask for the right.
        Error::Write {
            path: place,
            source,
        } => match source.kind() {
            std::io::ErrorKind::PermissionDenied => translated(NO_PERMISSION),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
                filled(DISK_FULL, &[&path(place)])
            }
            std::io::ErrorKind::ReadOnlyFilesystem => filled(READ_ONLY_DISK, &[&path(place)]),
            _ => filled(UNWRITABLE, &[&path(place)]),
        },
        Error::Source { path: place, .. } => filled(UNREADABLE, &[&path(place)]),
        Error::Changed { path: place } => filled(CHANGED, &[&path(place)]),
        // What is needed rounded up and what is free down, so that the
        // comparison holds as written (CONTRIBUTING §5d rule 55).
        Error::NoSpace { needed, available } => {
            let notation = atomos_desktop_kit::numbers::notation();
            filled(
                NO_SPACE,
                &[
                    &Stored(*needed).written_rounded(Rounding::Up, &notation),
                    &Stored(*available).written_rounded(Rounding::Down, &notation),
                ],
            )
        }
        Error::NotModifiable { .. } => translated(NOT_MODIFIABLE),
        Error::SingleFile { .. } => translated(SINGLE_FILE),
        Error::AddedToItself => translated(ADDED_TO_ITSELF),
        Error::InvalidName { name, refusal } => refused_name(name, *refusal),
        Error::NotUtf8 { name } => filled(NAME_REFUSED, &[name]),
        Error::HasRefused { .. } => translated(HAS_REFUSED),
        Error::NameTaken { path: place } => filled(NAME_TAKEN, &[&place.file_name()]),
    }
}

/// What the person reads of a name refused, as upstream's rename said it.
#[must_use]
pub fn refused_name(name: &str, refusal: Refusal) -> String {
    match refusal {
        Refusal::Empty => translated(NAME_VOID),
        Refusal::Separator => filled(NAME_INVALID, &[name, "/"]),
        _ => filled(NAME_REFUSED, &[name]),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use atomos_archive::name::{Bounds, Form, Name, Refusal};
    use atomos_archive_manager_model::error::Error;
    use atomos_archive_manager_model::format::by_name;
    use atomos_archive_manager_model::reading::{self, QUIET};

    use super::{
        ARCHIVE_MANAGER, LOADING, OPEN, SKIPPED, all, counted, failure, filled, note, refused_name,
        translated,
    };

    /// An error of the system of `kind`.
    fn system(kind: io::ErrorKind) -> io::Error {
        io::Error::from(kind)
    }

    #[test]
    fn every_failure_of_the_engine_is_worded() {
        let path = PathBuf::from("/srv/project.zip");
        let Some((gzip, _)) = by_name("x.gz") else {
            panic!("no gzip");
        };
        let format = gzip.format;
        let open = |kind| Error::Open {
            path: path.clone(),
            source: system(kind),
        };
        let worded = [
            (Error::Cancelled, ""),
            (open(io::ErrorKind::NotFound), "Archive not found"),
            (
                open(io::ErrorKind::PermissionDenied),
                "You don\u{2019}t have the right permissions.",
            ),
            (
                open(io::ErrorKind::InvalidData),
                "\u{201c}/srv/project.zip\u{201d} could not be read.",
            ),
            (Error::Unsupported, "Archive type not supported."),
            (
                Error::Damaged {
                    path: path.clone(),
                    source: system(io::ErrorKind::InvalidData),
                },
                "The archive is damaged.",
            ),
            (
                Error::Encrypted {
                    entry: "secret.txt".to_owned(),
                },
                "\u{201c}secret.txt\u{201d} is encrypted, which is not supported.",
            ),
            (
                Error::TooManyEntries { limit: 7 },
                "The archive holds more than 7 entries.",
            ),
            (
                Error::Write {
                    path: path.clone(),
                    source: system(io::ErrorKind::Other),
                },
                "\u{201c}/srv/project.zip\u{201d} could not be written.",
            ),
            (
                Error::Source {
                    path: path.clone(),
                    source: system(io::ErrorKind::Other),
                },
                "\u{201c}/srv/project.zip\u{201d} could not be read.",
            ),
            (
                Error::Changed { path: path.clone() },
                "\u{201c}/srv/project.zip\u{201d} changed while it was read.",
            ),
            (
                Error::NoSpace {
                    needed: 2001,
                    available: 1999,
                },
                "There is not enough free space: 2.1\u{a0}kB are needed, 1.9\u{a0}kB are free.",
            ),
            (
                Error::NotModifiable { format },
                "This archive type cannot be modified",
            ),
            (
                Error::SingleFile { format },
                "This archive type holds exactly one file.",
            ),
            (
                Error::AddedToItself,
                "You can\u{2019}t add an archive to itself.",
            ),
            (
                Error::HasRefused { count: 2 },
                "The archive holds entries whose names were refused, and is not changed.",
            ),
        ];
        for (error, words) in worded {
            assert_eq!(failure(&error), words, "{}", atomos_error::said(&error));
        }
    }

    #[test]
    fn every_failure_of_a_name_is_worded() {
        let worded = [
            (
                Error::InvalidName {
                    name: String::new(),
                    refusal: Refusal::Empty,
                },
                "New name is void, please type a name.",
            ),
            (
                Error::NotUtf8 {
                    name: "caf\u{fffd}".to_owned(),
                },
                "\u{201c}caf\u{fffd}\u{201d} cannot be a name in this archive.",
            ),
            (
                Error::NameTaken {
                    path: Name::read(b"docs/notes.txt", Form::Normalised, Bounds::default())
                        .unwrap_or_else(|refusal| panic!("{refusal:?}")),
                },
                "\u{201c}notes.txt\u{201d} is already in the archive.",
            ),
        ];
        for (error, words) in worded {
            assert_eq!(failure(&error), words, "{}", atomos_error::said(&error));
        }
    }

    /// A reader that failed is said as the archive damaged, whichever way
    /// it failed: the person can do the same about either.
    /// Verifies: M12.29 (an archive whose names are encrypted is said as
    /// encrypted). Technique: partition (a file's name, a path of none).
    /// Oracle: specification (the person sees the archive by its name).
    #[test]
    fn an_archive_whose_names_are_encrypted_is_said_by_its_file_s_name() {
        for (path, said) in [
            (
                "/srv/hidden.7z",
                "\u{201c}hidden.7z\u{201d} is encrypted, which is not supported.",
            ),
            (
                "/",
                "\u{201c}/\u{201d} is encrypted, which is not supported.",
            ),
        ] {
            let error = Error::NamesEncrypted {
                path: PathBuf::from(path),
            };
            assert_eq!(failure(&error), said);
        }
    }

    #[test]
    fn a_reader_s_failure_is_said_as_a_damaged_archive() {
        let damaged = failure(&Error::Damaged {
            path: PathBuf::from("/srv/project.zip"),
            source: system(io::ErrorKind::InvalidData),
        });
        for source in [
            reading::Failure::Deadline {
                helper: reading::NAME,
                within: QUIET,
            },
            reading::Failure::Breach {
                helper: reading::NAME,
                breach: reading::Breach::OutOfTurn {
                    said: "a listing before the format",
                },
            },
        ] {
            let error = Error::Reader { source };
            assert_eq!(failure(&error), damaged, "{}", atomos_error::said(&error));
        }
        assert_eq!(damaged, "The archive is damaged.");
    }

    #[test]
    fn a_write_s_failure_says_what_the_person_can_do() {
        let path = PathBuf::from("/srv/project.zip");
        let worded = [
            (
                Error::Write {
                    path: path.clone(),
                    source: system(io::ErrorKind::PermissionDenied),
                },
                "You don\u{2019}t have the right permissions.",
            ),
            (
                Error::Write {
                    path: path.clone(),
                    source: system(io::ErrorKind::StorageFull),
                },
                "\u{201c}/srv/project.zip\u{201d} could not be written: the disk is full.",
            ),
            (
                Error::Write {
                    path: path.clone(),
                    source: system(io::ErrorKind::QuotaExceeded),
                },
                "\u{201c}/srv/project.zip\u{201d} could not be written: the disk is full.",
            ),
            (
                Error::Write {
                    path: path.clone(),
                    source: system(io::ErrorKind::ReadOnlyFilesystem),
                },
                "\u{201c}/srv/project.zip\u{201d} could not be written: the disk is read-only.",
            ),
        ];
        for (error, words) in worded {
            assert_eq!(failure(&error), words, "{}", atomos_error::said(&error));
        }
    }

    #[test]
    fn every_refused_name_is_said_with_its_reason() {
        assert_eq!(
            refused_name("", Refusal::Empty),
            "New name is void, please type a name."
        );
        assert_eq!(
            refused_name("a/b", Refusal::Separator),
            "Name \u{201c}a/b\u{201d} is not valid because it contains at least one of the following characters: /, please type other name."
        );
        for refusal in [
            Refusal::Parent,
            Refusal::Nul,
            Refusal::TooLong,
            Refusal::TooDeep,
            Refusal::Absolute,
            Refusal::NonCanonical,
            Refusal::Outside,
        ] {
            assert_eq!(
                refused_name("..", refusal),
                "\u{201c}..\u{201d} cannot be a name in this archive."
            );
        }
    }

    #[test]
    fn messages_are_translated_by_their_context_and_counted_by_their_plural() {
        assert_eq!(translated(ARCHIVE_MANAGER), "Archive Manager");
        assert_eq!(translated(OPEN), "Open", "a message in a context");
        assert_eq!(filled(LOADING, &["a.zip"]), "Loading \u{201c}a.zip\u{201d}");
        assert_eq!(counted(SKIPPED, 1), "1 file was not extracted");
        assert_eq!(counted(SKIPPED, 3), "3 files were not extracted");
        assert!(all().contains(&ARCHIVE_MANAGER));
        assert!(all().iter().any(|message| note(*message).is_some()));
    }
}
