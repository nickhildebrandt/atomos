// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as Loupe 48.1
//! wrote it (`src/widgets/image_window.rs`, `src/widgets/image_view.rs`,
//! `data/resources/gtk/help-overlay.ui`) or as the port adds it, and the
//! one way a message is translated: looked up in the program's domain, then
//! filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages and the kit's are looked
//! up, listed and held to the translation template alike. The messages of
//! the interface definitions are in `data/ui/`. The model says nothing a
//! person reads: its view module is numbers and paths alone.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-image-viewer";

/// The context of the shortcuts dialog's titles.
const SHORTCUTS: &str = "shortcut window";

/// The program's name, and the window's title while it shows no picture.
pub const IMAGE_VIEWER: Message = Message::new("Image Viewer");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("View images");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Image Viewer");

/// The file chooser's title.
pub const OPEN_IMAGE: Message = Message::new("Open Image");
/// The file chooser's filter of the pictures the viewer reads.
pub const SUPPORTED_FORMATS: Message = Message::new("Supported image formats");
/// The file chooser's filter of every file.
pub const ALL_FILES: Message = Message::new("All files");
/// The toast of a picture copied.
pub const COPIED: Message = Message::new("Image copied to clipboard");
/// The zoom level on its button: `%d` the percent (new in the port, in
/// printf's form; upstream's `{} %`).
pub const ZOOM_LEVEL: Message = Message::new("%d %%");

/// Why a picture could not be shown: its format is none the decode helper
/// reads.
pub const UNSUPPORTED: Message = Message::new("The image format is not supported.");
/// Why: the file is damaged, or not the picture its name says.
pub const DAMAGED: Message = Message::new("The image is damaged.");
/// Why: the picture is larger than the decode helper decodes.
pub const TOO_LARGE: Message = Message::new("The image is too large to be shown.");
/// Why: anything else -- the file unreadable, the helper ended.
pub const UNREADABLE: Message = Message::new("The image could not be read.");

/// The shortcuts dialog's sections, as upstream's, beside the kit's
/// general one (`translation::SECTION_GENERAL`): the section of moving
/// between the folder's pictures.
pub const SECTION_NAVIGATE: Message = Message::in_context(SHORTCUTS, "Navigate Images");
/// The section of turning the picture.
pub const SECTION_ROTATE: Message = Message::in_context(SHORTCUTS, "Rotate Image");
/// The section of zooming.
pub const SECTION_ZOOM: Message = Message::in_context(SHORTCUTS, "Zoom Image");
/// The section of the window's view.
pub const SECTION_VIEW: Message = Message::in_context(SHORTCUTS, "View");

/// `win.open`.
pub const SHORTCUT_OPEN: Label = Label::in_context(SHORTCUTS, "Open Files");
/// `win.copy-image`.
pub const SHORTCUT_COPY: Label = Label::in_context(SHORTCUTS, "Copy Image to Clipboard");
/// `win.image-right`, the next picture where text runs left to right.
pub const SHORTCUT_NEXT: Label = Label::in_context(SHORTCUTS, "Next Image");
/// `win.image-left`, the previous picture where text runs left to right.
pub const SHORTCUT_PREVIOUS: Label = Label::in_context(SHORTCUTS, "Previous Image");
/// `win.first`.
pub const SHORTCUT_FIRST: Label = Label::in_context(SHORTCUTS, "First Image");
/// `win.last`.
pub const SHORTCUT_LAST: Label = Label::in_context(SHORTCUTS, "Last Image");
/// `win.rotate-cw`.
pub const SHORTCUT_ROTATE_CW: Label = Label::in_context(SHORTCUTS, "Rotate Clockwise");
/// `win.rotate-ccw`.
pub const SHORTCUT_ROTATE_CCW: Label = Label::in_context(SHORTCUTS, "Rotate Counterclockwise");
/// `win.zoom-in`.
pub const SHORTCUT_ZOOM_IN: Label = Label::in_context(SHORTCUTS, "Zoom In");
/// `win.zoom-out`.
pub const SHORTCUT_ZOOM_OUT: Label = Label::in_context(SHORTCUTS, "Zoom Out");
/// `win.zoom-best-fit`.
pub const SHORTCUT_BEST_FIT: Label = Label::in_context(SHORTCUTS, "Best Fit");
/// `win.zoom-to-exact-100`.
pub const SHORTCUT_ORIGINAL: Label = Label::in_context(SHORTCUTS, "Original Scale");
/// `win.zoom-to-exact-200`.
pub const SHORTCUT_DOUBLE: Label = Label::in_context(SHORTCUTS, "200% Scale");
/// `win.toggle-fullscreen`.
pub const SHORTCUT_FULLSCREEN: Label = Label::in_context(SHORTCUTS, "Toggle Fullscreen");
/// `win.leave-fullscreen`.
pub const SHORTCUT_LEAVE_FULLSCREEN: Label = Label::in_context(SHORTCUTS, "Leave Fullscreen");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 1] = [ABOUT];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        IMAGE_VIEWER,
        SUMMARY,
        ABOUT.message(),
        OPEN_IMAGE,
        SUPPORTED_FORMATS,
        ALL_FILES,
        COPIED,
        ZOOM_LEVEL,
        UNSUPPORTED,
        DAMAGED,
        TOO_LARGE,
        UNREADABLE,
        SECTION_NAVIGATE,
        SECTION_ROTATE,
        SECTION_ZOOM,
        SECTION_VIEW,
        SHORTCUT_OPEN.message(),
        SHORTCUT_COPY.message(),
        SHORTCUT_NEXT.message(),
        SHORTCUT_PREVIOUS.message(),
        SHORTCUT_FIRST.message(),
        SHORTCUT_LAST.message(),
        SHORTCUT_ROTATE_CW.message(),
        SHORTCUT_ROTATE_CCW.message(),
        SHORTCUT_ZOOM_IN.message(),
        SHORTCUT_ZOOM_OUT.message(),
        SHORTCUT_BEST_FIT.message(),
        SHORTCUT_ORIGINAL.message(),
        SHORTCUT_DOUBLE.message(),
        SHORTCUT_FULLSCREEN.message(),
        SHORTCUT_LEAVE_FULLSCREEN.message(),
    ]
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    translation::message(DOMAIN, &message)
}

/// `message`, translated and filled with `arguments`.
#[must_use]
pub fn filled(message: Message, arguments: &[&str]) -> String {
    atomos_gettext::filled(&translated(message), arguments)
}

/// What a translator is told of `message`: what its placeholders stand
/// for.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        ZOOM_LEVEL => Some(
            "Translators: The zoom level of the image shown; %d is the percent, %% the percent sign. Write it as your language writes a percentage, for example \"%d\u{a0}%%\".",
        ),
        _ => None,
    }
}
