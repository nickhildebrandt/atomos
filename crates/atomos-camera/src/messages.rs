// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Camera wrote it (`src/widgets/*.rs`, `data/resources/ui/shortcuts.ui`)
//! or as the port adds it, and the one way a message is translated: looked
//! up in the program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages, the model's and the kit's
//! are looked up, listed and held to the translation template alike. The
//! messages of the interface definition are in `data/ui/`, and the model's
//! in its own listing ([`atomos_camera_model::text::messages`]).

use atomos_camera_model::text;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-camera";

/// The context of the shortcuts dialog's titles, as upstream gives them.
const SHORTCUTS: &str = "shortcut window";

/// The program's name, upstream's.
pub const CAMERA: Message = Message::new("Camera");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Take pictures and videos");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Message = Message::new("_About Camera");

/// The shutter in the picture mode: its tooltip and accessible name.
pub const TAKE_PICTURE: Message = Message::new("Take Picture");
/// The shutter in the video mode, while no video is recorded.
pub const START_RECORDING: Message = Message::new("Start Recording");
/// The shutter while a video is recorded.
pub const STOP_RECORDING: Message = Message::new("Stop Recording");
/// The shutter while a countdown runs (new in the port: upstream's shutter
/// cancelled its countdown unsaid).
pub const CANCEL_COUNTDOWN: Message = Message::new("Cancel Countdown");

/// The toast where the last capture could not be opened (new in the port:
/// upstream showed it in a gallery of its own).
pub const GALLERY_FAILED: Message = Message::new("Could not open the last capture");
/// The toast where a code's text was copied
/// (`src/widgets/qr_bottom_sheet.rs:107`).
pub const COPIED: Message = Message::new("Copied to clipboard");
/// The toast where a link read could not be opened (new in the port).
pub const LINK_FAILED: Message = Message::new("Could not open the link");
/// Which part a code read is of a message cut into several (structured
/// append), `%1$s` its number from one and `%2$s` how many there are, in
/// the sheet of the code (new in the port: upstream read one code alone).
pub const PART: Message = Message::new("Part %1$s of %2$s");

/// Why the screen is held on: what the session lists the app with (new in
/// the port: upstream's reason was untranslated).
pub const SHOWING: Message = Message::new("The camera is shown");
/// Why the session's end and sleep are held off (new in the port).
pub const RECORDING: Message = Message::new("A video is being recorded");

/// What the automatic size of a camera does (new in the port: upstream
/// chose alone; the model's choice, `mode::chosen`).
pub const SIZE_AUTOMATIC: Message =
    Message::new("The largest size up to Full HD at a smooth frame rate.");
/// What a camera's largest size does (new in the port).
pub const SIZE_LARGEST: Message = Message::new("The sharpest picture; the largest files.");
/// What a size below the largest does (new in the port).
pub const SIZE_SMALLER: Message = Message::new("Less sharp than the largest; smaller files.");
/// What the automatic frame rate does (new in the port).
pub const RATE_AUTOMATIC: Message =
    Message::new("The fastest rate the size allows, up to 30 frames a second.");
/// What a size's fastest rate does (new in the port).
pub const RATE_FASTEST: Message = Message::new("The smoothest movement; the largest files.");
/// What a rate below the fastest does (new in the port).
pub const RATE_SLOWER: Message = Message::new("Less smooth movement; smaller files.");
/// The preferences' choice of the session's default microphone (new in the
/// port).
pub const DEFAULT_MICROPHONE: Message = Message::new("Default Microphone");
/// A frame rate in the preferences, `%s` the frames a second (new in the
/// port).
pub const FRAMES_PER_SECOND: Message = Message::new("%s fps");
/// A microphone chosen and not connected, `%s` its description, in the
/// preferences (new in the port; the Sound Recorder's words).
pub const NOT_CONNECTED: Message = Message::new("%s (not connected)");
/// The toast where the microphone the preferences choose is not connected
/// as a video starts, `%s` its description (new in the port; the Sound
/// Recorder's words).
pub const MICROPHONE_MISSING: Message =
    Message::new("\"%s\" is not connected: recording from the default microphone");

/// The toast where a picture could not be taken.
pub const PICTURE_FAILED: Message = Message::new("Could not take picture");
/// The toast where a video could not be recorded.
pub const VIDEO_FAILED: Message = Message::new("Could not record video");
/// The failure page's description where the Camera portal fails, refuses
/// to be asked or answers wrongly (new in the port: upstream ran without
/// the portal where it was missing, which the rulebook, R22.22, forbids).
pub const PORTAL_FAILED: Message = Message::new("The camera portal failed");
/// The failure page's description where the app has no session bus, so
/// that no portal could be asked (new in the port).
pub const NO_SESSION_BUS: Message =
    Message::new("The camera portal could not be reached: there is no session bus");

/// The option `--version` (new in the port: upstream had no command line).
pub const OPTION_VERSION: Message = Message::new("Print version information and exit");

/// The shortcuts dialog's first section.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// `app.shortcuts`.
pub const SHORTCUT_SHORTCUTS: Message = Message::in_context(SHORTCUTS, "Show Shortcuts");
/// F10, the main menu.
pub const SHORTCUT_MENU: Message = Message::in_context(SHORTCUTS, "Main Menu");
/// `app.help` (new in the port: upstream has no help).
pub const SHORTCUT_HELP: Message = Message::in_context(SHORTCUTS, "Show Help");
/// `window.close`.
pub const SHORTCUT_CLOSE_WINDOW: Message = Message::in_context(SHORTCUTS, "Close Window");
/// `app.quit`.
pub const SHORTCUT_QUIT: Message = Message::in_context(SHORTCUTS, "Quit");
/// The shortcuts dialog's section of the camera.
pub const SECTION_CAMERA: Message = Message::in_context(SHORTCUTS, "Camera");
/// `win.mode::picture`.
pub const SHORTCUT_PICTURE_MODE: Message = Message::in_context(SHORTCUTS, "Picture Mode");
/// `win.mode::video`.
pub const SHORTCUT_RECORDING_MODE: Message = Message::in_context(SHORTCUTS, "Recording Mode");
/// `win.shutter`.
pub const SHORTCUT_SHUTTER: Message =
    Message::in_context(SHORTCUTS, "Take Picture or Start Recording");
/// `app.preferences`, as upstream's shortcuts window names it.
pub const SHORTCUT_PREFERENCES: Message =
    Message::in_context("Shortcut window description", "Open Preferences");
/// `win.guidelines`.
pub const SHORTCUT_GUIDELINES: Message =
    Message::in_context(SHORTCUTS, "Show/Hide Composition Guidelines");
/// The shortcuts dialog's section of the gallery.
pub const SECTION_GALLERY: Message = Message::in_context(SHORTCUTS, "Gallery");
/// `win.gallery` (new in the port: upstream's key opened and closed a
/// gallery of its own).
pub const SHORTCUT_GALLERY: Message = Message::in_context(SHORTCUTS, "Open Last Capture");

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        CAMERA,
        SUMMARY,
        ABOUT,
        TAKE_PICTURE,
        START_RECORDING,
        STOP_RECORDING,
        CANCEL_COUNTDOWN,
        GALLERY_FAILED,
        COPIED,
        LINK_FAILED,
        PART,
        SHOWING,
        RECORDING,
        SIZE_AUTOMATIC,
        SIZE_LARGEST,
        SIZE_SMALLER,
        RATE_AUTOMATIC,
        RATE_FASTEST,
        RATE_SLOWER,
        DEFAULT_MICROPHONE,
        FRAMES_PER_SECOND,
        NOT_CONNECTED,
        MICROPHONE_MISSING,
        PICTURE_FAILED,
        VIDEO_FAILED,
        PORTAL_FAILED,
        NO_SESSION_BUS,
        OPTION_VERSION,
        SECTION_GENERAL,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_MENU,
        SHORTCUT_PREFERENCES,
        SHORTCUT_HELP,
        SHORTCUT_CLOSE_WINDOW,
        SHORTCUT_QUIT,
        SECTION_CAMERA,
        SHORTCUT_PICTURE_MODE,
        SHORTCUT_RECORDING_MODE,
        SHORTCUT_SHUTTER,
        SHORTCUT_GUIDELINES,
        SECTION_GALLERY,
        SHORTCUT_GALLERY,
    ]
}

/// The note a translator reads beside `message`, upstream's word for word
/// where upstream has one (`src/utils.rs:20, 39`).
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        text::PHOTO_FROM => Some(
            "TRANSLATORS Do NOT translate {date}. This will appear as, e.g. \"Photo from 2023-05-21 11-05-59.12345\" and it will be used as a file name.",
        ),
        text::RECORDING_FROM => Some(
            "TRANSLATORS Do NOT translate {date}. This will appear as, e.g. \"Recording from 2023-05-21 11-05-59.12345\" and it will be used as a file name.",
        ),
        FRAMES_PER_SECOND => Some("TRANSLATORS %s is a frame rate, such as 30 or 29.97"),
        PART => Some(
            "Translators: a QR code that is one of several parts of a message, such as \"Part 2 of 3\": %1$s is its number, %2$s how many there are.",
        ),
        MICROPHONE_MISSING | NOT_CONNECTED => {
            Some("Translators: %s is the name of a microphone, such as \"Built-in Audio\".")
        }
        _ => None,
    }
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}

/// `message`, translated, its placeholders filled with `values` by the
/// desktop's one filler.
#[must_use]
pub fn filled(message: Message, values: &[&str]) -> String {
    atomos_gettext::filled(&translated(message), values)
}
