// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Settings wrote it (`shell/cc-application.c`, `shell/shortcuts-dialog.blp`)
//! or as the port adds it, and the one way a message or a model's text is
//! translated: looked up in the program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages, the model's and the kit's
//! are looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the model's
//! in its own listing ([`atomos_system_settings_model::messages`]).

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_system_settings_model::{datetime, power};

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-system-settings";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcuts dialog";

/// The program's name.
pub const SETTINGS: Message = Message::new("Settings");
/// The program's sentence, its desktop entry's comment: the port's, as
/// upstream's metainfo summary names GNOME's desktop (the rulebook, R1.1).
pub const SUMMARY: Message = Message::new("Configure your system");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Settings");

/// `--version`'s description.
pub const OPTION_VERSION: Message = Message::new("Display version number");
/// `--list`'s description.
pub const OPTION_LIST: Message = Message::new("List possible panel names and exit");
/// `--search`'s description.
pub const OPTION_SEARCH: Message = Message::new("Search for the string");
/// The panel the command line names.
pub const OPTION_PANEL: Message = Message::new("Panel to display");
/// What the command line said of a panel it does not know: the port's.
pub const UNKNOWN_PANEL: Message = Message::new("There is no panel named “%s”.");

/// What the window says when a service refused a change: the port's.
pub const REFUSED: Message = Message::new("The setting could not be changed");

/// The shortcuts dialog's general section.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// The shortcuts dialog's panels section.
pub const SECTION_PANELS: Message = Message::in_context(SHORTCUTS, "Panels");
/// The shortcuts dialog's search section.
pub const SECTION_SEARCH: Message = Message::in_context(SHORTCUTS, "Search");
/// Quit.
pub const SHORTCUT_QUIT: Label = Label::in_context(SHORTCUTS, "Quit");
/// Search.
pub const SHORTCUT_SEARCH: Label = Label::in_context(SHORTCUTS, "Search");
/// Help.
pub const SHORTCUT_HELP: Label = Label::in_context(SHORTCUTS, "Show help");
/// The shortcuts.
pub const SHORTCUT_SHORTCUTS: Label = Label::in_context(SHORTCUTS, "Keyboard shortcuts");
/// Back.
pub const SHORTCUT_BACK: Label = Label::in_context(SHORTCUTS, "Go back to previous panel");
/// Cancel a search.
pub const SHORTCUT_CANCEL_SEARCH: Label = Label::in_context(SHORTCUTS, "Cancel search");
/// Close the window: the port's, as every app of the desktop has it.
pub const SHORTCUT_CLOSE_WINDOW: Label = Label::in_context(SHORTCUTS, "Close window");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 1] = [ABOUT];

/// Every message of the program's own code.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        SETTINGS,
        SUMMARY,
        ABOUT.message(),
        OPTION_VERSION,
        OPTION_LIST,
        OPTION_SEARCH,
        OPTION_PANEL,
        UNKNOWN_PANEL,
        REFUSED,
        SECTION_GENERAL,
        SECTION_PANELS,
        SECTION_SEARCH,
        SHORTCUT_QUIT.message(),
        SHORTCUT_SEARCH.message(),
        SHORTCUT_HELP.message(),
        SHORTCUT_SHORTCUTS.message(),
        SHORTCUT_BACK.message(),
        SHORTCUT_CANCEL_SEARCH.message(),
        SHORTCUT_CLOSE_WINDOW.message(),
    ]
}

/// What a translator is told of `message`, the program's or the model's:
/// what its placeholders stand for, in upstream's words where upstream has
/// the message.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        UNKNOWN_PANEL => Some("Translators: %s is the panel name the command line gave."),
        power::messages::PERCENTAGE => Some(
            "Translators: This is the battery charge level percentage (e.g. 50%). This could be localized to account for local Percent sign formatting guidelines.",
        ),
        power::messages::HELD_POWER_SAVER | power::messages::HELD_PERFORMANCE => {
            Some("Translators: \"%s\" is an application name")
        }
        datetime::messages::NOW_12 => {
            Some("Translators: This is the full date and time format used in 12-hour mode.")
        }
        datetime::messages::NOW_24 => {
            Some("Translators: This is the full date and time format used in 24-hour mode.")
        }
        _ => None,
    }
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}
