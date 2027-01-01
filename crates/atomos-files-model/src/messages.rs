// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model says to a person: every message untranslated, as GNOME
//! Files wrote it, so that its translations apply unchanged.
//!
//! The model translates nothing. A message is the desktop's one message
//! type, [`atomos_gettext::Message`] (CONTRIBUTING §5d rule 28): the
//! `msgid` upstream hands `gettext(3)` -- byte for byte, the curly quotes
//! included -- with its `msgctxt` where it has one and its plural form where
//! it is a plural. A [`Text`] is a message with the arguments that fill its
//! `printf` placeholders in the order they are written, and with its count
//! where it is a plural: the count chooses the form and fills the first
//! placeholder, written by the program in the reader's digit groups, the
//! arguments the placeholders after it. The program looks the message up in
//! its catalogue and then fills it, and [`Text`]'s `Display` fills the
//! English original, which is what a test or a person without a catalogue
//! reads. [`all`] lists every message the crate can return, which the
//! program's tests hold against the translation template, and [`note`] says
//! to a translator what the placeholders of a message new in the port stand
//! for.

use std::fmt;

use atomos_gettext::Message;

/// A message to show, with what fills it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    /// The message, untranslated.
    pub message: Message,
    /// The count of a plural message (`ngettext`'s `n`), which chooses its
    /// form and fills its first placeholder (`%d`).
    pub count: Option<u64>,
    /// The arguments of the message's placeholders (`%s`), in order, after
    /// the count's where it has one.
    pub arguments: Vec<String>,
}

impl Text {
    /// `message` with nothing to fill.
    #[must_use]
    pub fn of(message: Message) -> Self {
        Self::with(message, &[])
    }

    /// `message` with its placeholders' arguments.
    #[must_use]
    pub fn with(message: Message, arguments: &[&str]) -> Self {
        Self {
            message,
            count: None,
            arguments: arguments
                .iter()
                .map(|argument| (*argument).to_owned())
                .collect(),
        }
    }

    /// The plural `message` in the form `count` chooses, the count its
    /// first placeholder and `arguments` the placeholders after it.
    #[must_use]
    pub fn counted(message: Message, count: u64, arguments: &[&str]) -> Self {
        Self {
            count: Some(count),
            ..Self::with(message, arguments)
        }
    }
}

impl fmt::Display for Text {
    /// The English original with its placeholders filled by the desktop's
    /// one filler, as a translation is filled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.count.map(|count| count.to_string());
        let filling: Vec<&str> = count
            .iter()
            .chain(&self.arguments)
            .map(String::as_str)
            .collect();
        formatter.write_str(&atomos_gettext::filled(
            self.message.english(self.count),
            &filling,
        ))
    }
}

// A name a person types for a new folder or a rename
// (src/nautilus-filename-validator.c).

/// A file's new name that holds a slash.
pub const FILE_SLASH: Message = Message::new("File names cannot contain \u{201c}/\u{201d}");
/// A folder's new name that holds a slash.
pub const FOLDER_SLASH: Message = Message::new("Folder names cannot contain \u{201c}/\u{201d}");
/// A file's new name that is `.` or `..`.
pub const FILE_DOTS: Message =
    Message::new("A file cannot be called \u{201c}.\u{201d} or \u{201c}..\u{201d}");
/// A folder's new name that is `.` or `..`.
pub const FOLDER_DOTS: Message =
    Message::new("A folder cannot be called \u{201c}.\u{201d} or \u{201c}..\u{201d}");
/// A file's new name longer than its folder allows.
pub const FILE_TOO_LONG: Message = Message::new("File name is too long");
/// A folder's new name longer than its folder allows.
pub const FOLDER_TOO_LONG: Message = Message::new("Folder name is too long");
/// A file's new name that starts with a dot, which hides it: a warning.
pub const FILE_HIDDEN: Message =
    Message::new("Files with \u{201c}.\u{201d} at the beginning of their name are hidden");
/// A folder's new name that starts with a dot, which hides it: a warning.
pub const FOLDER_HIDDEN: Message =
    Message::new("Folders with \u{201c}.\u{201d} at the beginning of their name are hidden");
/// A new name a file of the folder already has.
pub const FILE_EXISTS: Message = Message::new("A file with that name already exists");
/// A new name a folder of the folder already has.
pub const FOLDER_EXISTS: Message = Message::new("A folder with that name already exists");

// A location that could not be shown (src/nautilus-window-slot.c,
// nautilus_window_slot_display_view_selection_failure).

/// The heading of every failure to show a location.
pub const TROUBLE: Message = Message::new("Oops! Something went wrong.");
/// A location that does not exist, `%s` its path.
pub const NOT_FOUND_NAMED: Message =
    Message::new("Unable to find \u{201c}%s\u{201d}. Please check the spelling and try again.");
/// A location that does not exist and has no path.
pub const NOT_FOUND: Message =
    Message::new("Unable to find the requested file. Please check the spelling and try again.");
/// A location that is no folder.
pub const NOT_A_FOLDER: Message =
    Message::new("This location doesn\u{2019}t appear to be a folder.");
/// A location the person may not read.
pub const NO_PERMISSION: Message =
    Message::new("Don\u{2019}t have permission to access the requested location.");
/// A location of a scheme Files does not open, `%s` the scheme.
pub const UNSUPPORTED_SCHEME: Message =
    Message::new("\u{201c}%s\u{201d} locations are not supported.");
/// A location Files cannot handle, and no scheme to name.
pub const UNHANDLED_LOCATION: Message = Message::new("Unable to handle this kind of location.");
/// A failure of no kind named above, `%s` the system's own words.
pub const UNHANDLED_ERROR: Message = Message::new("Unhandled error message: %s");

/// Every message the crate can return.
///
/// Each module's messages are a run of their own below, in the order the
/// module declares them; a module new to the list adds its run at the end.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        // naming
        FILE_SLASH,
        FOLDER_SLASH,
        FILE_DOTS,
        FOLDER_DOTS,
        FILE_TOO_LONG,
        FOLDER_TOO_LONG,
        FILE_HIDDEN,
        FOLDER_HIDDEN,
        FILE_EXISTS,
        FOLDER_EXISTS,
        // listing and location
        TROUBLE,
        NOT_FOUND_NAMED,
        NOT_FOUND,
        NOT_A_FOLDER,
        NO_PERMISSION,
        UNSUPPORTED_SCHEME,
        UNHANDLED_LOCATION,
        UNHANDLED_ERROR,
        // conflict
        crate::conflict::COPY,
        crate::conflict::NTH_COPY,
        // operation
        crate::operation::ERROR_WHILE_COPYING,
        crate::operation::ERROR_WHILE_MOVING,
        crate::operation::CANNOT_COPY_INTO_ITSELF,
        crate::operation::CANNOT_MOVE_INTO_ITSELF,
        crate::operation::DESTINATION_INSIDE_SOURCE,
        crate::operation::ERROR_COPYING_INTO,
        crate::operation::ERROR_MOVING_INTO,
        crate::operation::ERROR_WHILE_DELETING,
        crate::operation::SYSTEM_WORDS,
        crate::operation::ITEM_COULD_NOT_BE_RENAMED,
        crate::operation::NAME_ALREADY_USED,
        crate::operation::NO_SUCH_ITEM,
        crate::operation::NO_PERMISSION_TO_RENAME,
        crate::operation::NAME_NOT_VALID,
        crate::operation::NAME_TOO_LONG,
        crate::operation::RENAME_BUSY,
        crate::operation::COULD_NOT_RENAME,
        crate::operation::ERROR_WHILE_CREATING_DIRECTORY,
        crate::operation::ERROR_CREATING_DIRECTORY,
        // trash
        crate::trash::ERROR_WHILE_TRASHING,
        crate::trash::CANNOT_BE_RESTORED,
        crate::trash::COULD_NOT_DETERMINE_ORIGINAL,
        // undo
        crate::undo::UNDO_COPY,
        crate::undo::REDO_COPY,
        crate::undo::UNDO_COPY_ITEMS,
        crate::undo::REDO_COPY_ITEMS,
        crate::undo::UNDO_DUPLICATE,
        crate::undo::REDO_DUPLICATE,
        crate::undo::UNDO_DUPLICATE_ITEMS,
        crate::undo::REDO_DUPLICATE_ITEMS,
        crate::undo::UNDO_MOVE,
        crate::undo::REDO_MOVE,
        crate::undo::UNDO_MOVE_ITEMS,
        crate::undo::REDO_MOVE_ITEMS,
        crate::undo::UNDO_RENAME,
        crate::undo::REDO_RENAME,
        crate::undo::UNDO_TRASH,
        crate::undo::REDO_TRASH,
        crate::undo::UNDO_RESTORE,
        crate::undo::REDO_RESTORE,
        crate::undo::UNDO_CREATE_FOLDER,
        crate::undo::REDO_CREATE_FOLDER,
        // search
        crate::search::RESULTS,
        crate::search::FIRST_RESULTS,
        crate::search::FOLDERS_HELD,
        crate::search::INDEX_INCOMPLETE,
        crate::search::INDEX_UNREAD,
        crate::search::NOT_ASKED,
        crate::search::STOPPED_SO_FAR,
        crate::search::STOPPED_EMPTY,
        crate::search::PASSED_OVER,
        // a folder's and the trash's listing cut at their bounds
        crate::listing::MORE_ENTRIES,
        crate::trash::MORE_TRASHED,
    ]
}

/// What the placeholders of a message new in the port stand for, said to
/// its translator in the template; none for upstream's, whose own
/// catalogues translate them.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        crate::search::RESULTS | crate::search::FIRST_RESULTS => {
            Some("Translators: %d is a number of files and folders a search found.")
        }
        crate::search::FOLDERS_HELD => {
            Some("Translators: %d is the most folders a search holds waiting to be searched.")
        }
        crate::search::STOPPED_SO_FAR | crate::search::STOPPED_EMPTY => {
            Some("Translators: %d is the number of seconds a search may run.")
        }
        crate::search::PASSED_OVER => Some(
            "Translators: %d is a number of folders a search could not read, %s the name of the first of them.",
        ),
        crate::listing::MORE_ENTRIES => {
            Some("Translators: %d is the most files and folders a folder's view lists.")
        }
        crate::trash::MORE_TRASHED => {
            Some("Translators: %d is the most files and folders the trash's view lists.")
        }
        _ => None,
    }
}
