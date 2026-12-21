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

/// The toast where a picture could not be taken.
pub const PICTURE_FAILED: Message = Message::new("Could not take picture");
/// The toast where a video could not be recorded.
pub const VIDEO_FAILED: Message = Message::new("Could not record video");
/// The status page's description where the Camera portal does not answer
/// (new in the port: upstream ran without the portal where it was
/// missing, which the rulebook, R22.22, forbids).
pub const PORTAL_MISSING: Message = Message::new("The camera portal is not available");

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
        PICTURE_FAILED,
        VIDEO_FAILED,
        PORTAL_MISSING,
        OPTION_VERSION,
        SECTION_GENERAL,
        SHORTCUT_SHORTCUTS,
        SHORTCUT_MENU,
        SHORTCUT_HELP,
        SHORTCUT_CLOSE_WINDOW,
        SHORTCUT_QUIT,
        SECTION_CAMERA,
        SHORTCUT_PICTURE_MODE,
        SHORTCUT_RECORDING_MODE,
        SHORTCUT_SHUTTER,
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
        _ => None,
    }
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}
