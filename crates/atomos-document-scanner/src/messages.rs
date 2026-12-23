// SPDX-License-Identifier: GPL-3.0-or-later

//! Every message the program's own code shows, untranslated, as GNOME
//! Document Scanner wrote it (`src/app-window.vala`,
//! `src/simple-scan.vala`, `data/ui/shortcuts-dialog.ui`) or as the port
//! adds it, and the one way a message is translated: looked up in the
//! program's domain, then filled.
//!
//! A message is the desktop's one message type, [`Message`] (CONTRIBUTING
//! §5d rule 28), so that the program's messages, the model's and the kit's
//! are looked up, listed and held to the translation template alike. The
//! messages of the interface definitions are in `data/ui/`, and the model's
//! in its own listing ([`atomos_document_scanner_model::text::messages`]).

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_document_scanner_model::text::Text;
use atomos_gettext::Message;

/// The program's translation domain.
pub const DOMAIN: &str = "atomos-document-scanner";

/// The context of the shortcuts dialog's titles.
const SHORTCUTS: &str = "shortcut window";

/// The program's name.
pub const DOCUMENT_SCANNER: Message = Message::new("Document Scanner");
/// The program's sentence, its desktop entry's comment.
pub const SUMMARY: Message = Message::new("Make a digital copy of your photos and documents");
/// The primary menu's item that shows the about dialog.
pub const ABOUT: Label = Label::new("_About Document Scanner");
/// The option `--version` (upstream's `--version`).
pub const OPTION_VERSION: Message = Message::new("Show release version");

/// The status while the scanners are looked for.
pub const SEARCHING: Message = Message::new("Searching for Scanners…");
/// The status once a scanner is chosen.
pub const READY: Message = Message::new("Ready to Scan");
/// The status where no scanner was found.
pub const NO_SCANNERS: Message = Message::new("No Scanners Detected");
/// What to do where no scanner was found.
pub const CHECK_SCANNER: Message =
    Message::new("Please check your scanner is connected and powered on");
/// The Scan button's tooltip for a single page.
pub const SCAN_SINGLE: Message = Message::new("Scan a Single Page");
/// Its tooltip for several pages.
pub const SCAN_MULTIPLE: Message = Message::new("Scan Multiple Pages");
/// The accessible name of the Scan button's arrow, its tooltip's text.
pub const SCAN_OPTIONS: Message = Message::new("Scan Options");

/// The save dialog's title.
pub const SAVE_AS: Message = Message::new("Save As");
/// Its button.
pub const SAVE: Label = Label::new("_Save");
/// A document's first name.
pub const SCANNED_DOCUMENT: Message = Message::new("Scanned Document");
/// The PDF filter.
pub const PDF_FILTER: Message = Message::new("PDF (multi-page document)");
/// The JPEG filter.
pub const JPEG_FILTER: Message = Message::new("JPEG (compressed)");
/// The PNG filter.
pub const PNG_FILTER: Message = Message::new("PNG (lossless)");
/// The toast of a document saved.
pub const SAVED: Message = Message::new("Document Saved");
/// The question before a document with changes is dropped.
pub const SAVE_CURRENT: Message = Message::new("Save current document?");
/// Its warning.
pub const CHANGES_LOST: Message =
    Message::new("If you don’t save, changes will be permanently lost.");
/// The question before the window with changes closes.
pub const SAVE_BEFORE_QUITTING: Message = Message::new("Save document before quitting?");
/// The button that drops the changes.
pub const DISCARD: Label = Label::new("_Discard Changes");
/// The heading of the question before a file is replaced: `%s` the file's
/// name (upstream's, with its two spaces).
pub const REPLACE_HEADING: Message =
    Message::new("A file named “%s” already exists.  Do you want to replace it?");
/// Its button.
pub const REPLACE: Label = Label::new("_Replace");
/// The button that closes without saving.
pub const QUIT_WITHOUT_SAVING: Label = Label::new("_Quit without Saving");
/// A dialog's Cancel.
pub const CANCEL: Label = Label::new("_Cancel");
/// An alert's Close.
pub const CLOSE: Label = Label::new("_Close");
/// Why the session's end is held off (new in the port).
pub const UNSAVED: Message = Message::new("The scanned document has not been saved");

/// A resolution's label, the default's (upstream's
/// `src/preferences-dialog.vala`), `%d` the dots per inch.
pub const DPI_DEFAULT: Message = Message::new("%d dpi (default)");
/// The lowest resolution's label.
pub const DPI_DRAFT: Message = Message::new("%d dpi (draft)");
/// The highest resolution's label.
pub const DPI_HIGH: Message = Message::new("%d dpi (high resolution)");
/// Any other resolution's label.
pub const DPI: Message = Message::new("%d dpi");
/// The compression scale's smallest end.
pub const MINIMUM_SIZE: Message = Message::new("Minimum size");
/// Its largest end.
pub const FULL_DETAIL: Message = Message::new("Full detail");
/// The reordering dialog's title (upstream's, in its context).
pub const REORDER_TITLE: Message = Message::in_context("dialog title", "Reorder Pages");
/// The fronts, then the backs, put together.
pub const COMBINE_SIDES: Label = Label::new("Combine sides");
/// The fronts, then the backs reversed, put together.
pub const COMBINE_SIDES_REVERSE: Label = Label::new("Combine sides (reverse)");
/// The odd pages turned.
pub const FLIP_ODD: Label = Label::new("Flip odd pages upside-down");
/// The even pages turned.
pub const FLIP_EVEN: Label = Label::new("Flip even pages upside-down");
/// The order reversed.
pub const REVERSE: Label = Label::new("Reverse");

/// The banner of a scanner that compresses every page with loss (new in
/// the port, SC-11).
pub const LOSSY_ONLY: Message =
    Message::new("This scanner sends compressed pages only: fine detail may be lost");
/// The key confirmation's heading (new in the port, decision 0224).
pub const CONFIRM_HEADING: Message = Message::new("Confirm the Scanner");
/// Its body: `%1$s` the scanner's name, `%2$s` the certificate's
/// fingerprint, `%3$s` the key's.
pub const CONFIRM_BODY: Message = Message::new(
    "Compare these fingerprints with the ones “%1$s” shows on its panel or its own web page. Confirm only if one of them is the same.\n\nCertificate (SHA-256): %2$s\n\nPublic key (SHA-256): %3$s",
);
/// Its button.
pub const CONFIRM: Label = Label::new("C_onfirm");

/// The shortcuts dialog's section of the app.
pub const SECTION_GENERAL: Message = Message::in_context(SHORTCUTS, "General");
/// Its section of scanning.
pub const SECTION_SCANNING: Message = Message::in_context(SHORTCUTS, "Scanning");
/// Its section of the pages.
pub const SECTION_MODIFICATION: Message = Message::in_context(SHORTCUTS, "Document Modification");
/// Its section of the document.
pub const SECTION_MANAGEMENT: Message = Message::in_context(SHORTCUTS, "Document Management");
/// `app.help`.
pub const SHORTCUT_HELP: Label = Label::in_context(SHORTCUTS, "Show Help");
/// F10, the main menu.
pub const SHORTCUT_MENU: Label = Label::in_context(SHORTCUTS, "Open Menu");
/// The shortcuts dialog's title of Preferences.
pub const SHORTCUT_PREFERENCES: Label = Label::in_context(SHORTCUTS, "Show Preferences");
/// `app.shortcuts`.
pub const SHORTCUT_SHORTCUTS: Label = Label::in_context(SHORTCUTS, "Keyboard Shortcuts");
/// `app.quit`.
pub const SHORTCUT_QUIT: Label = Label::in_context(SHORTCUTS, "Quit");
/// `win.scan::single`.
pub const SHORTCUT_SCAN: Label = Label::in_context(SHORTCUTS, "Scan a Single Page");
/// `win.scan::adf`.
pub const SHORTCUT_SCAN_ALL: Label =
    Label::in_context(SHORTCUTS, "Scan all Pages From Document Feeder");
/// `win.scan::batch`.
pub const SHORTCUT_SCAN_BATCH: Label =
    Label::in_context(SHORTCUTS, "Scan Continuously From Flatbed Scanner");
/// `win.stop`.
pub const SHORTCUT_STOP: Label = Label::in_context(SHORTCUTS, "Stop Scan in Progress");
/// `win.move-left`.
pub const SHORTCUT_MOVE_LEFT: Label = Label::in_context(SHORTCUTS, "Move Page Left");
/// `win.move-right`.
pub const SHORTCUT_MOVE_RIGHT: Label = Label::in_context(SHORTCUTS, "Move Page Right");
/// `win.rotate-left`.
pub const SHORTCUT_ROTATE_LEFT: Label =
    Label::in_context(SHORTCUTS, "Rotate Page to the Left (Anti-Clockwise)");
/// `win.rotate-right`.
pub const SHORTCUT_ROTATE_RIGHT: Label =
    Label::in_context(SHORTCUTS, "Rotate Page to the Right (Clockwise)");
/// `win.delete-page`.
pub const SHORTCUT_DELETE: Label = Label::in_context(SHORTCUTS, "Delete Page");
/// `win.new-document`.
pub const SHORTCUT_NEW: Label = Label::in_context(SHORTCUTS, "Start new Document");
/// `win.save`.
pub const SHORTCUT_SAVE: Label = Label::in_context(SHORTCUTS, "Save Scanned Document");
/// `window.close` (new in the port: every app of the desktop closes its
/// window so, R7.1).
pub const SHORTCUT_CLOSE_WINDOW: Label = Label::in_context(SHORTCUTS, "Close Window");

/// Every label of the program's own -- a button's, a dialog's response,
/// a menu's entry, a toast's or a banner's button -- marked so in its
/// translations, whose catalogues end it in no ellipsis in any language
/// (the desktop's rulebook, R23.6); the shortcuts' names are
/// [`crate::application::PROGRAM`]'s.
pub const LABELS: [Label; 13] = [
    ABOUT,
    CANCEL,
    COMBINE_SIDES,
    COMBINE_SIDES_REVERSE,
    CONFIRM,
    DISCARD,
    FLIP_EVEN,
    FLIP_ODD,
    QUIT_WITHOUT_SAVING,
    REPLACE,
    REVERSE,
    SAVE,
    CLOSE,
];

/// Every message of the program's own code, in the order the template
/// lists them.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![
        DOCUMENT_SCANNER,
        SUMMARY,
        ABOUT.message(),
        OPTION_VERSION,
        SEARCHING,
        READY,
        NO_SCANNERS,
        CHECK_SCANNER,
        SCAN_SINGLE,
        SCAN_MULTIPLE,
        SCAN_OPTIONS,
        SAVE_AS,
        SAVE.message(),
        SCANNED_DOCUMENT,
        PDF_FILTER,
        JPEG_FILTER,
        PNG_FILTER,
        SAVED,
        SAVE_CURRENT,
        CHANGES_LOST,
        SAVE_BEFORE_QUITTING,
        DISCARD.message(),
        REPLACE_HEADING,
        REPLACE.message(),
        QUIT_WITHOUT_SAVING.message(),
        CANCEL.message(),
        CLOSE.message(),
        UNSAVED,
        DPI_DEFAULT,
        DPI_DRAFT,
        DPI_HIGH,
        DPI,
        MINIMUM_SIZE,
        FULL_DETAIL,
        REORDER_TITLE,
        COMBINE_SIDES.message(),
        COMBINE_SIDES_REVERSE.message(),
        FLIP_ODD.message(),
        FLIP_EVEN.message(),
        REVERSE.message(),
        LOSSY_ONLY,
        CONFIRM_HEADING,
        CONFIRM_BODY,
        CONFIRM.message(),
        SECTION_GENERAL,
        SECTION_SCANNING,
        SECTION_MODIFICATION,
        SECTION_MANAGEMENT,
        SHORTCUT_HELP.message(),
        SHORTCUT_MENU.message(),
        SHORTCUT_PREFERENCES.message(),
        SHORTCUT_SHORTCUTS.message(),
        SHORTCUT_QUIT.message(),
        SHORTCUT_SCAN.message(),
        SHORTCUT_SCAN_ALL.message(),
        SHORTCUT_SCAN_BATCH.message(),
        SHORTCUT_STOP.message(),
        SHORTCUT_MOVE_LEFT.message(),
        SHORTCUT_MOVE_RIGHT.message(),
        SHORTCUT_ROTATE_LEFT.message(),
        SHORTCUT_ROTATE_RIGHT.message(),
        SHORTCUT_DELETE.message(),
        SHORTCUT_NEW.message(),
        SHORTCUT_SAVE.message(),
        SHORTCUT_CLOSE_WINDOW.message(),
    ]
}

/// `message`, translated.
#[must_use]
pub fn translated(message: Message) -> String {
    text(&Text::of(message))
}

/// `message`, translated and filled with `arguments`.
#[must_use]
pub fn filled(message: Message, arguments: &[&str]) -> String {
    text(&Text::with(message, arguments))
}

/// `text`, translated and filled: its message looked up in the program's
/// domain, in its context, and its placeholders filled by the desktop's
/// one filler.
#[must_use]
pub fn text(text: &Text) -> String {
    atomos_gettext::filled(
        &translation::message(DOMAIN, &text.message),
        &text.arguments,
    )
}

/// What a translator is told of `message`: what its placeholders stand
/// for; the model's notes beside the program's.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message {
        DPI_DEFAULT => Some("Preferences dialog: Label for default resolution in resolution list"),
        DPI_DRAFT => Some("Preferences dialog: Label for minimum resolution in resolution list"),
        DPI_HIGH => Some("Preferences dialog: Label for maximum resolution in resolution list"),
        DPI => Some(
            "Preferences dialog: Label for resolution value in resolution list (dpi = dots per inch)",
        ),
        REPLACE_HEADING => Some("Translators: %s is the name of the file that would be replaced."),
        CONFIRM_BODY => Some(
            "Translators: %1$s is the scanner's name, %2$s the SHA-256 fingerprint of its certificate, %3$s that of its public key, each in colon-separated hexadecimal.",
        ),
        _ => atomos_document_scanner_model::text::note(message),
    }
}
