// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Sound Recorder wrote it (`src/*.ts`, `data/ui/help-overlay.ui`) or as
//! the port adds it, and the one way a message is translated: looked up in
//! the program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages, the model's and the kit's
//! are looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the model's
//! in its own listing ([`atomos_sound_recorder_model::text::messages`]).

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;
use atomos_sound_recorder_model::text::Text;
use atomos_sound_recorder_model::{age, naming};

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-sound-recorder";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcut window";

/// The program's name: upstream's until it was renamed Vocalis.
pub const SOUND_RECORDER: Message = Message::new("Sound Recorder");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Record sound via the microphone and play it back");
/// The primary menu's item that shows the about dialog, its access key
/// marked (new in the port: upstream's "About Vocalis" has none, and the
/// rulebook, R23.2, gives every item one).
pub const ABOUT: Label = Label::new("_About Sound Recorder");

/// The toast of a deleted recording, `%s` its name.
pub const DELETED: Message = Message::new("\"%s\" deleted");
/// The toast's button that takes a deletion back.
pub const UNDO: Label = Label::new("Undo");

/// The toast where the microphone the preferences choose is not
/// connected, `%s` its description (new in the port: upstream recorded
/// from the default only).
pub const MICROPHONE_MISSING: Message =
    Message::new("\"%s\" is not connected: recording from the default microphone");

/// Why Record is disabled where the sound server has no microphone, said
/// in the banner under the header bar and in Record's tooltip (new in the
/// port: upstream recorded an empty file, #33).
pub const NO_MICROPHONE: Message = Message::new("No microphone is connected");
/// Why Record is disabled where no sound server answers, so that no
/// microphone can be found, said as [`NO_MICROPHONE`] is (new in the
/// port).
pub const NO_SOUND_SERVER: Message =
    Message::new("No sound service is running, so no microphone can be found");

/// The export dialog's title.
pub const EXPORT_TITLE: Message = Message::new("Export Recording");
/// The export dialog's button.
pub const EXPORT: Label = Label::new("_Export");

/// The toast where a recording failed (new in the port: upstream only
/// logged).
pub const RECORDING_FAILED: Message = Message::new("The recording failed");
/// The toast where a recording could not be exported (new in the port:
/// upstream ignored it).
pub const EXPORT_FAILED: Message = Message::new("The recording could not be exported");
/// The toast where a recording could not be deleted (new in the port).
pub const DELETE_FAILED: Message = Message::new("The recording could not be deleted");
/// A rename the file system refused for the name being taken (new in the
/// port: upstream marked the entry red).
pub const NAME_TAKEN: Message = Message::new("A recording with that name already exists");
/// A rename the file system refused otherwise (new in the port).
pub const RENAME_FAILED: Message = Message::new("The recording could not be renamed");
/// Why the session's end and the machine's sleep are held off while a
/// recording runs, as the session shows it (new in the port:
/// upstream held nothing off).
pub const RECORDING_RUNS: Message = Message::new("A recording is in progress");
/// Why the screen stays on and the machine awake while a recording plays
/// (new in the port: upstream held nothing off while it played; the
/// rulebook, R23.15).
pub const PLAYBACK_RUNS: Message = Message::new("A recording is playing");
/// The player's waveform, as a screen reader names it (new in the port:
/// upstream's waveform could not be reached by keyboard).
pub const POSITION: Message = Message::new("Playback position");

/// A recording the player could not play (new in the port: upstream
/// said nothing).
pub const PLAYBACK_FAILED: Message = Message::new("The recording could not be played");
/// The option `--version` (upstream's, which it did not translate).
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The shortcuts dialog's first section.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// Its second.
pub const SECTION_RECORDING: Message = Message::in_context(SHORTCUTS, "Recording");
/// `recorder.start`.
pub const SHORTCUT_RECORD: Label = Label::in_context(SHORTCUTS, "Record");
/// `recorder.stop`.
pub const SHORTCUT_STOP: Label = Label::in_context(SHORTCUTS, "Stop Recording");
/// Space: `recorder.pause`, `recorder.resume`, `recording.play` and
/// `recording.pause`.
pub const SHORTCUT_PLAY_PAUSE: Label = Label::in_context(SHORTCUTS, "Play / Pause / Resume");
/// Delete: `recorder.cancel` and `recording.delete`.
pub const SHORTCUT_DELETE: Label = Label::in_context(SHORTCUTS, "Delete");
/// F10, the main menu.
pub const SHORTCUT_MENU: Label = Label::in_context(SHORTCUTS, "Open menu");
/// `app.preferences` (new in the port: upstream has no preferences).
pub const SHORTCUT_PREFERENCES: Label = Label::in_context(SHORTCUTS, "Show Preferences");
/// `app.shortcuts`.
pub const SHORTCUT_SHORTCUTS: Label = Label::in_context(SHORTCUTS, "Keyboard shortcuts");
/// `app.help` (new in the port: upstream has no help).
pub const SHORTCUT_HELP: Label = Label::in_context(SHORTCUTS, "Show Help");
/// `window.close` (new in the port: upstream's dialog did not show it).
pub const SHORTCUT_CLOSE_WINDOW: Label = Label::in_context(SHORTCUTS, "Close Window");
/// `app.quit`.
pub const SHORTCUT_QUIT: Label = Label::in_context(SHORTCUTS, "Quit");
/// `recording.seek-backward`.
pub const SHORTCUT_SEEK_BACKWARD: Label = Label::in_context(SHORTCUTS, "Seek Backward");
/// `recording.seek-forward`.
pub const SHORTCUT_SEEK_FORWARD: Label = Label::in_context(SHORTCUTS, "Seek Forward");
/// `recording.rename`.
pub const SHORTCUT_RENAME: Label = Label::in_context(SHORTCUTS, "Rename");
/// `recording.export`.
pub const SHORTCUT_EXPORT: Label = Label::in_context(SHORTCUTS, "Export");
/// `win.search` (new in the port: upstream had no search).
pub const SHORTCUT_SEARCH: Label = Label::in_context(SHORTCUTS, "Search");

/// The preferences' row of the microphone's default (new in the port).
pub const SYSTEM_DEFAULT: Message = Message::new("System Default");
/// A microphone chosen and not connected, `%s` its description (new in
/// the port).
pub const NOT_CONNECTED: Message = Message::new("%s (not connected)");
/// The folder dialog's title (new in the port).
pub const FOLDER_TITLE: Message = Message::new("Recordings Folder");
/// The folder dialog's button (new in the port).
pub const FOLDER_SELECT: Label = Label::new("_Select");
/// The toast where the folder chosen is not a local one (new in the port).
pub const FOLDER_NOT_LOCAL: Message =
    Message::new("Only a folder on this computer can hold recordings");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 4] = [ABOUT, UNDO, FOLDER_SELECT, EXPORT];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        SOUND_RECORDER,
        SUMMARY,
        ABOUT.message(),
        DELETED,
        UNDO.message(),
        MICROPHONE_MISSING,
        NO_MICROPHONE,
        NO_SOUND_SERVER,
        EXPORT_TITLE,
        EXPORT.message(),
        RECORDING_FAILED,
        EXPORT_FAILED,
        DELETE_FAILED,
        NAME_TAKEN,
        RENAME_FAILED,
        RECORDING_RUNS,
        PLAYBACK_RUNS,
        POSITION,
        PLAYBACK_FAILED,
        OPTION_VERSION,
        SECTION_GENERAL,
        SHORTCUT_RECORD.message(),
        SHORTCUT_STOP.message(),
        SHORTCUT_PLAY_PAUSE.message(),
        SHORTCUT_DELETE.message(),
        SHORTCUT_MENU.message(),
        SHORTCUT_PREFERENCES.message(),
        SHORTCUT_SHORTCUTS.message(),
        SHORTCUT_HELP.message(),
        SHORTCUT_CLOSE_WINDOW.message(),
        SHORTCUT_QUIT.message(),
        SECTION_RECORDING,
        SHORTCUT_SEEK_BACKWARD.message(),
        SHORTCUT_SEEK_FORWARD.message(),
        SHORTCUT_RENAME.message(),
        SHORTCUT_EXPORT.message(),
        SHORTCUT_SEARCH.message(),
        SYSTEM_DEFAULT,
        NOT_CONNECTED,
        FOLDER_TITLE,
        FOLDER_SELECT.message(),
        FOLDER_NOT_LOCAL,
    ]
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&Text::of(message))
}

/// `text`, translated and filled: its message looked up in the program's
/// domain -- in its context, and in the form its count chooses -- and its
/// placeholders filled by the desktop's one filler.
#[must_use]
pub fn text(text: &Text) -> String {
    let template = match text.count {
        Some(count) => translation::counted(DOMAIN, &text.message, count),
        None => translation::message(DOMAIN, &text.message),
    };
    atomos_gettext::filled(&template, &text.arguments)
}

/// What a translator is told of `message`: what its placeholder stands for,
/// or upstream's own note.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        DELETED => Some("Translators: %s is the name of the recording that was deleted."),
        MICROPHONE_MISSING | NOT_CONNECTED => {
            Some("Translators: %s is the name of a microphone, such as \"Built-in Audio\".")
        }
        naming::RECORDING => Some(
            "Translators: \"Recording %d\" is the default name assigned to a file created by the application (for example, \"Recording 1\").",
        ),
        naming::CHARACTER => {
            Some("Translators: %s is the character a file name cannot hold, such as /.")
        }
        age::DAYS => Some("Translators: %d is the number of days."),
        age::WEEKS => Some("Translators: %d is the number of weeks."),
        age::MONTHS => Some("Translators: %d is the number of months."),
        age::YEARS => Some("Translators: %d is the number of years."),
        _ => None,
    }
}
