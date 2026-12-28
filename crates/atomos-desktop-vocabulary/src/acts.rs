// SPDX-License-Identifier: Apache-2.0

//! The catalogue: every act more than one program of the desktop does, by
//! the one word and the keys each has everywhere (the desktop's rulebook,
//! R23.6 and R23.9). An app, the shell and the greeter name these acts by
//! these constants, never by words of their own; an act only one app does
//! is that app's own word, held to title case by the kit's label.
//!
//! The words are GNOME's where GNOME has one word for the act (Files', the
//! Text Editor's, the HIG's): "Move to Trash", "Save As", "Select None".
//! Where an app's upstream said the act otherwise ("Save with another
//! name", "Find/Replace", "Show or hide hidden files") the catalogue's word
//! is the one taken.
//!
//! **Find and search** are two acts on one key, as R23.4 tells them apart:
//! a search filters a list or a location, a find moves through a
//! document's matches; `Ctrl+F` is the one an app has. **`Ctrl+H`** is
//! likewise the hidden files of an app of locations and the replacing of a
//! document (GNOME Files', GNOME Text Editor's and GTK's file chooser's
//! keys). **`Delete`** is no act's: it deletes what the focused view
//! holds -- a character, a file to the Trash, a scanned page, an alarm --
//! and only `Shift+Delete` says for good (Delete Permanently).
//!
//! **Putting a new item in an app's list** -- the Clocks' world clock,
//! alarm, stopwatch and timer, the "+" at a header's start -- is said
//! "Add" with the item's noun ("Add Alarm"), never "New" or "Create":
//! "New" makes a window, a tab, a folder or a document, which are no
//! items of a list (GNOME's HIG). That is a rule of the words, not an act
//! of the catalogue, since each app has its own nouns.
//!
//! ## An act
//!
//! An act every app names alike: its name, its command and its keys.
//!
//! - The **name** is what the shortcuts dialog lists the act as, and what
//!   a button that does it says as its tooltip and accessible name: "Save
//!   As". It is a message in GNOME's context of shortcut names, `shortcut
//!   window`, which the kit's common rows have too, so that a catalogue
//!   taken over from GNOME's translates it where GNOME's did.
//! - The **command** is the name with its mnemonic, as a menu's entry or a
//!   button says it: "Save _As". One mnemonic per act, the same in every
//!   app's menu.
//! - The **keys** are the act's keys across the desktop, the first its
//!   own (R23.9); none where the act has none.
//!
//! An act is made by a `const fn` that holds what R23.6 asks of every
//! command's label -- title case, no ellipsis -- and that the command is
//! the name and its mnemonic, nothing else; so an act that breaks it is a
//! program that does not compile, and every label made from it carries
//! the rule.
//!
//! ```
//! use atomos_desktop_vocabulary::acts::Act;
//!
//! // Its twin, which compiles: the same act in title case.
//! const SAVE_AS: Act = Act::new("Save As", "Save _As", &[]);
//! ```
//!
//! ```compile_fail
//! use atomos_desktop_vocabulary::acts::Act;
//!
//! // Refused when the program is compiled: the name is not in title case.
//! const SAVE_AS: Act = Act::new("Save as", "Save _as", &[]);
//! ```

use atomos_gettext::{Message, ends_in_ellipsis};

use crate::case::is_title_case;
use crate::key::Key;

/// The context of an act's name: GNOME's for the names its shortcuts
/// windows list, so that their catalogues' translations apply.
pub const NAME_CONTEXT: &str = "shortcut window";

/// What a refused act's constructor says, when the program is compiled.
const REFUSED: &str = "an act's name is in title case and ends in no ellipsis, and its command is the name with a mnemonic (the desktop's rulebook, R23.6)";

/// An act: its name, its command and its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Act {
    /// The name, in [`NAME_CONTEXT`]: a shortcut's name, a button's
    /// tooltip.
    pub name: Message,
    /// The command: the name with its mnemonic, a menu's entry.
    pub command: Message,
    /// The keys across the desktop, the first its own; none where it has
    /// none.
    pub keys: &'static [Key],
}

impl Act {
    /// The act named `name`, said as `command` in a menu, on `keys`.
    ///
    /// # Panics
    ///
    /// Where the name is not in title case or ends in an ellipsis, or the
    /// command is not the name with one mnemonic: in a constant, when the
    /// program is compiled.
    #[must_use]
    pub const fn new(name: &'static str, command: &'static str, keys: &'static [Key]) -> Self {
        assert!(
            is_title_case(name) && !ends_in_ellipsis(name) && is_mnemonic_of(command, name),
            "{}",
            REFUSED
        );
        Self {
            name: Message::in_context(NAME_CONTEXT, name),
            command: Message::new(command),
            keys,
        }
    }

    /// Whether `key` is one of its keys.
    #[must_use]
    pub const fn has(self, key: Key) -> bool {
        let mut index = 0;
        while index < self.keys.len() {
            if self.keys[index].is(key) {
                return true;
            }
            index += 1;
        }
        false
    }
}

/// Whether `command` is `name` with one underscore before one of its
/// letters or digits, the mnemonic.
pub(crate) const fn is_mnemonic_of(command: &str, name: &str) -> bool {
    let (command, name) = (command.as_bytes(), name.as_bytes());
    if command.len() != name.len() + 1 {
        return false;
    }
    let mut taken = false;
    let (mut from, mut to) = (0, 0);
    while from < command.len() {
        if command[from] == b'_' && !taken {
            taken = true;
            from += 1;
            if from == command.len() || !command[from].is_ascii_alphanumeric() {
                return false;
            }
            continue;
        }
        if to == name.len() || command[from] != name[to] {
            return false;
        }
        from += 1;
        to += 1;
    }
    taken
}

/// Opens the selected item, or a document chosen in the file chooser.
pub const OPEN: Act = Act::new("Open", "_Open", &[Key::named("o").control()]);

/// Opens the selected file with an app chosen for it.
pub const OPEN_WITH: Act = Act::new("Open With", "Open _With", &[]);

/// Shows the file or the folder in Files, its folder open and it selected
/// (`org.freedesktop.FileManager1`).
pub const SHOW_IN_FILES: Act = Act::new("Show in Files", "_Show in Files", &[]);

/// Copies the file's location to the clipboard.
pub const COPY_LOCATION: Act = Act::new("Copy Location", "Copy _Location", &[]);

/// Writes the document to its file.
pub const SAVE: Act = Act::new("Save", "_Save", &[Key::named("s").control()]);

/// Writes the document, or a copy of what is shown, to a file chosen now:
/// every act that asks where it writes ("Export").
pub const SAVE_AS: Act = Act::new("Save As", "Save _As", &[Key::named("s").control().shift()]);

/// Gives the selected item another name.
pub const RENAME: Act = Act::new("Rename", "_Rename", &[Key::named("F2")]);

/// Moves the selection to the Trash, a toast offering its undoing; a view
/// of files binds it to `Delete`, which is no act's across the desktop.
pub const MOVE_TO_TRASH: Act = Act::new("Move to Trash", "Move to _Trash", &[]);

/// Deletes the selection for good, asking first (R23.8): from the Trash,
/// or where its place has no Trash, as an archive's members.
pub const DELETE_PERMANENTLY: Act = Act::new(
    "Delete Permanently",
    "_Delete Permanently",
    &[Key::named("Delete").shift()],
);

/// Shows the properties of the selection or the document.
pub const PROPERTIES: Act = Act::new("Properties", "_Properties", &[Key::named("Return").alt()]);

/// Extracts an archive's members into a folder.
pub const EXTRACT: Act = Act::new("Extract", "_Extract", &[]);

/// Makes an archive of the selection.
pub const COMPRESS: Act = Act::new("Compress", "_Compress", &[]);

/// Searches: filters a list or a location by what is typed (R23.4).
pub const SEARCH: Act = Act::new("Search", "_Search", &[Key::named("f").control()]);

/// Finds in a document: moves through its matches (R23.4).
pub const FIND: Act = Act::new("Find", "_Find", &[Key::named("f").control()]);

/// Finds in a document and replaces what is found.
pub const FIND_AND_REPLACE: Act = Act::new(
    "Find and Replace",
    "Find and _Replace",
    &[Key::named("h").control()],
);

/// Selects everything the view holds.
pub const SELECT_ALL: Act = Act::new("Select All", "Select _All", &[Key::named("a").control()]);

/// Selects nothing, GTK's key in every list and text.
pub const SELECT_NONE: Act = Act::new(
    "Select None",
    "Select _None",
    &[Key::named("a").control().shift()],
);

/// Goes back to the place shown before.
pub const BACK: Act = Act::new("Back", "_Back", &[Key::named("Left").alt()]);

/// Goes forward again.
pub const FORWARD: Act = Act::new("Forward", "_Forward", &[Key::named("Right").alt()]);

/// Goes to the place that holds this one.
pub const UP: Act = Act::new("Up", "_Up", &[Key::named("Up").alt()]);

/// Goes to the person's home folder.
pub const HOME: Act = Act::new("Home", "_Home", &[Key::named("Home").alt()]);

/// Edits the location as text (R23.4).
pub const ENTER_LOCATION: Act = Act::new(
    "Enter Location",
    "Enter _Location",
    &[Key::named("l").control()],
);

/// Shows the hidden files too, and hides them again.
pub const SHOW_HIDDEN_FILES: Act = Act::new(
    "Show Hidden Files",
    "Show _Hidden Files",
    &[Key::named("h").control()],
);

/// Reads again what is shown.
pub const REFRESH: Act = Act::new(
    "Refresh",
    "_Refresh",
    &[Key::named("F5"), Key::named("r").control()],
);

/// Opens another window of the app.
pub const NEW_WINDOW: Act = Act::new("New Window", "_New Window", &[Key::named("n").control()]);

/// Opens a new tab: in a tabbed app the main new thing, a document or a
/// workspace, opens in one (R23.3).
pub const NEW_TAB: Act = Act::new("New Tab", "New _Tab", &[Key::named("t").control()]);

/// Opens again the tab closed last.
pub const REOPEN_CLOSED_TAB: Act = Act::new(
    "Reopen Closed Tab",
    "_Reopen Closed Tab",
    &[Key::named("t").control().shift()],
);

/// Shows the next tab.
pub const NEXT_TAB: Act = Act::new(
    "Next Tab",
    "Ne_xt Tab",
    &[Key::named("Page_Down").control()],
);

/// Shows the tab before.
pub const PREVIOUS_TAB: Act = Act::new(
    "Previous Tab",
    "_Previous Tab",
    &[Key::named("Page_Up").control()],
);

/// Makes a new folder in the folder shown.
pub const NEW_FOLDER: Act = Act::new(
    "New Folder",
    "New _Folder",
    &[Key::named("n").control().shift()],
);

/// Prints the document.
pub const PRINT: Act = Act::new("Print", "_Print", &[Key::named("p").control()]);

/// Undoes the last act. A menu's entry or a toast's button that names what
/// it undoes takes that from the model ("Undo Move").
pub const UNDO: Act = Act::new("Undo", "_Undo", &[Key::named("z").control()]);

/// Does again what was undone.
pub const REDO: Act = Act::new("Redo", "_Redo", &[Key::named("z").control().shift()]);

/// Moves the selection to the clipboard.
pub const CUT: Act = Act::new("Cut", "Cu_t", &[Key::named("x").control()]);

/// Copies the selection to the clipboard.
pub const COPY: Act = Act::new("Copy", "_Copy", &[Key::named("c").control()]);

/// Puts the clipboard's content where the cursor is.
pub const PASTE: Act = Act::new("Paste", "_Paste", &[Key::named("v").control()]);

/// Opens the emoji chooser where text is typed: `Ctrl+.`, which GTK's text
/// widgets bind with `Ctrl+;` beside it; the desktop names the first alone,
/// in a context menu and the shortcuts dialog alike.
pub const INSERT_EMOJI: Act = Act::new(
    "Insert Emoji",
    "Insert _Emoji",
    &[Key::named("period").control()],
);

/// Shows the window over the whole screen, and leaves that again.
pub const FULLSCREEN: Act = Act::new("Fullscreen", "_Fullscreen", &[Key::named("F11")]);

/// Makes the content larger.
pub const ZOOM_IN: Act = Act::new(
    "Zoom In",
    "Zoom _In",
    &[
        Key::named("plus").control(),
        Key::named("equal").control(),
        Key::named("KP_Add").control(),
    ],
);

/// Makes the content smaller.
pub const ZOOM_OUT: Act = Act::new(
    "Zoom Out",
    "Zoom _Out",
    &[
        Key::named("minus").control(),
        Key::named("KP_Subtract").control(),
    ],
);

/// Shows the content at its own size again.
pub const RESET_ZOOM: Act = Act::new(
    "Reset Zoom",
    "_Reset Zoom",
    &[Key::named("0").control(), Key::named("KP_0").control()],
);

/// Locks the session.
pub const LOCK: Act = Act::new("Lock", "_Lock", &[]);

/// Suspends the machine.
pub const SUSPEND: Act = Act::new("Suspend", "_Suspend", &[]);

/// Restarts the machine.
pub const RESTART: Act = Act::new("Restart", "_Restart", &[]);

/// Powers the machine off.
pub const POWER_OFF: Act = Act::new("Power Off", "_Power Off", &[]);

/// Ends the person's session.
pub const LOG_OUT: Act = Act::new("Log Out", "_Log Out", &[]);

/// Begins a session, the greeter's.
pub const SIGN_IN: Act = Act::new("Sign In", "_Sign In", &[]);

/// Unlocks the session, the lock's.
pub const UNLOCK: Act = Act::new("Unlock", "_Unlock", &[]);

/// Proves who asks, the protected dialog's.
pub const AUTHENTICATE: Act = Act::new("Authenticate", "_Authenticate", &[]);

/// Begins a recording.
pub const RECORD: Act = Act::new("Record", "_Record", &[]);

/// Ends the recording and keeps it.
pub const STOP_RECORDING: Act = Act::new("Stop Recording", "_Stop Recording", &[]);

/// Begins what was set: a stopwatch, a timer.
pub const START: Act = Act::new("Start", "_Start", &[]);

/// Ends what runs.
pub const STOP: Act = Act::new("Stop", "S_top", &[]);

/// Holds what runs where it is.
pub const PAUSE: Act = Act::new("Pause", "_Pause", &[]);

/// Goes on from where it was held.
pub const RESUME: Act = Act::new("Resume", "_Resume", &[]);

/// Plays a recording.
pub const PLAY: Act = Act::new("Play", "_Play", &[]);

/// Throws away the recording in progress.
pub const DISCARD: Act = Act::new("Discard", "_Discard", &[]);

/// Every act of the catalogue, in the order above.
pub const ALL: [Act; 57] = [
    OPEN,
    OPEN_WITH,
    SHOW_IN_FILES,
    COPY_LOCATION,
    SAVE,
    SAVE_AS,
    RENAME,
    MOVE_TO_TRASH,
    DELETE_PERMANENTLY,
    PROPERTIES,
    EXTRACT,
    COMPRESS,
    SEARCH,
    FIND,
    FIND_AND_REPLACE,
    SELECT_ALL,
    SELECT_NONE,
    BACK,
    FORWARD,
    UP,
    HOME,
    ENTER_LOCATION,
    SHOW_HIDDEN_FILES,
    REFRESH,
    NEW_WINDOW,
    NEW_TAB,
    REOPEN_CLOSED_TAB,
    NEXT_TAB,
    PREVIOUS_TAB,
    NEW_FOLDER,
    PRINT,
    UNDO,
    REDO,
    CUT,
    COPY,
    PASTE,
    INSERT_EMOJI,
    FULLSCREEN,
    ZOOM_IN,
    ZOOM_OUT,
    RESET_ZOOM,
    LOCK,
    SUSPEND,
    RESTART,
    POWER_OFF,
    LOG_OUT,
    SIGN_IN,
    UNLOCK,
    AUTHENTICATE,
    RECORD,
    STOP_RECORDING,
    START,
    STOP,
    PAUSE,
    RESUME,
    PLAY,
    DISCARD,
];

/// The act `text` names in other words than the catalogue's: the same
/// words, cased otherwise ("Save as", "Select all"); none where `text`,
/// its mnemonic aside, is an act's name, or names no act. The mnemonic is
/// the menu's to place, as two entries of one menu must not share one
/// (`Mo_ve to Trash` where another entry has `_M`); an ellipsis at its
/// end is left to the label's own rule (R23.6). The test kit holds every
/// label, menu's entry, tooltip and accessible name of an app's interface
/// to it, so that a common act an app writes by hand is still the
/// catalogue's word.
#[must_use]
pub fn misworded(text: &str) -> Option<Act> {
    let words = without_mnemonic(text.trim_end_matches(['\u{2026}', '.']));
    let lower = words.to_lowercase();
    ALL.into_iter()
        .find(|act| act.name.identifier.to_lowercase() == lower && act.name.identifier != words)
}

/// `text` without its mnemonic's underscore.
fn without_mnemonic(text: &str) -> String {
    text.chars().filter(|letter| *letter != '_').collect()
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;

    use super::{ALL, Act, MOVE_TO_TRASH, NAME_CONTEXT, REFUSED, is_mnemonic_of, misworded};
    use crate::key::Key;

    const SAVE_AS: Act = Act::new("Save As", "Save _As", &[Key::named("s").control().shift()]);

    #[test]
    fn an_act_is_its_name_command_and_keys() {
        assert_eq!(SAVE_AS.name, Message::in_context(NAME_CONTEXT, "Save As"));
        assert_eq!(SAVE_AS.command, Message::new("Save _As"));
        assert_eq!(SAVE_AS.keys, [Key::named("s").control().shift()]);
        assert!(SAVE_AS.has(Key::named("s").control().shift()));
        assert!(!SAVE_AS.has(Key::named("s").control()));
    }

    #[test]
    fn a_command_is_its_name_with_one_mnemonic() {
        for (command, name) in [("Save _As", "Save As"), ("_Open", "Open"), ("Cu_t", "Cut")] {
            assert!(is_mnemonic_of(command, name), "{command}");
        }
        for (command, name) in [
            ("Save As", "Save As"),
            ("_Save _As", "Save As"),
            ("_Save Ax", "Save As"),
            ("Save As_", "Save As"),
            ("Save _ As", "Save As"),
            ("_Open", "Open Folder"),
            ("_Openx", "Open"),
        ] {
            assert!(!is_mnemonic_of(command, name), "{command}");
        }
    }

    /// An act made at run time, where it can be refused.
    fn made(name: &'static str, command: &'static str) -> Act {
        Act::new(name, command, &[])
    }

    #[test]
    fn an_act_that_breaks_the_rule_is_refused_with_it() {
        for (name, command) in [
            ("Save as", "Save _as"),
            ("Save As\u{2026}", "Save _As\u{2026}"),
            ("Save As", "Save As"),
        ] {
            let refused = std::panic::catch_unwind(|| made(name, command));
            let said = refused
                .err()
                .and_then(|payload| payload.downcast_ref::<String>().cloned());
            assert_eq!(said.as_deref(), Some(REFUSED), "{name:?}");
        }
        assert_eq!(made("Save As", "Save _As").keys, []);
    }

    #[test]
    fn no_act_is_named_twice() {
        for (index, act) in ALL.iter().enumerate() {
            for other in &ALL[index + 1..] {
                assert_ne!(act.name, other.name);
                assert_ne!(act.command, other.command);
            }
        }
    }

    #[test]
    fn an_act_in_other_words_than_the_catalogue_s_is_found() {
        assert_eq!(misworded("Save as"), Some(SAVE_AS));
        assert_eq!(misworded("save _as"), Some(SAVE_AS));
        assert_eq!(misworded("Move To _Trash"), Some(MOVE_TO_TRASH));
        assert_eq!(misworded("Mo_ve to Trash"), None);
        assert_eq!(misworded("Save As\u{2026}"), None);
        assert_eq!(misworded("Save _As..."), None);
        assert_eq!(misworded("Save As"), None);
        assert_eq!(misworded("Save _As"), None);
        assert_eq!(misworded("Save All"), None);
        assert_eq!(misworded(""), None);
    }
}
