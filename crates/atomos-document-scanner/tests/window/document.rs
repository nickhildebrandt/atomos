// SPDX-License-Identifier: GPL-3.0-or-later

//! The document as a whole: saved as one PDF, as a PNG or JPEG file a page,
//! in the format last saved where its name names none, through the save
//! dialog or failing; begun anew and closed, asking first where it has
//! changes; the session's end held off while it has; and its draft kept,
//! read back as the window opens again, and removed once it is saved.

#![expect(
    clippy::disallowed_types,
    reason = "a test reads the stacks of an app's templates (rulebook R20.8)"
)]

use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_kit::inhibit::Reason;
use atomos_desktop_testkit::chooser::Chooser;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::session::{self, Services};
use atomos_document_scanner::drafting::{self, DOCUMENT, Drafted};
use atomos_document_scanner::jpeg;
use atomos_document_scanner::messages;
use atomos_document_scanner::scanning::Scanning;
use atomos_document_scanner::settings::{SCHEMA, keys};
use atomos_document_scanner::window::Window;
use atomos_document_scanner_model::advice;
use atomos_document_scanner_model::export::{self, JpegEncoder as _};
use atomos_document_scanner_model::pixels::{Colour, Pixels};
use atomos_drafts::{INDEX, Store};
use atomos_journal::Priority;
use atomos_journal::message::document_scanner::DOCUMENT_SCANNER_DOCUMENT_NOT_SAVED;
use atomos_system_clock::SystemClock;

use super::editing::{with_pages, with_pages_by};
use super::service::{ScanService, Script, Shade};
use super::{
    act, alert, chooser_answered, descendants, dialog_of, dismissed, documents, drained,
    fresh_settings, idle, opened, registered, respond, said, scanned, scratch, text, until,
};

/// The tests of this module that run before any other names the Documents
/// folder.
pub(crate) fn before_saving_tests() -> Vec<Test> {
    vec![Test::new(
        "without_a_documents_folder_the_save_dialog_picks_none",
        save_dialog_without_documents,
    )]
}

/// The tests of this module.
pub(crate) fn document_tests() -> Vec<Test> {
    vec![
        Test::new("a_document_is_saved_as_one_pdf", pdf),
        Test::new(
            "a_pdf_is_dated_by_the_window_s_clock_in_the_machine_s_zone",
            pdf_dated,
        ),
        Test::new("several_pages_are_saved_as_numbered_pngs", pngs),
        Test::new("a_page_is_saved_as_jpeg_at_the_quality_set", jpeg_saved),
        Test::new(
            "a_name_without_extension_takes_the_format_last_saved",
            unnamed_format,
        ),
        Test::new("a_failed_save_is_said_and_keeps_the_changes", failed),
        Test::new("an_empty_document_is_not_saved", empty),
        Test::new(
            "the_save_dialog_offers_the_name_and_the_folder",
            save_dialog,
        ),
        Test::new(
            "a_page_too_wide_for_gdkpixbuf_is_refused",
            too_wide_for_pixbuf,
        ),
        Test::new("a_file_saved_over_keeps_its_permissions", saved_over),
        Test::new(
            "a_change_made_while_saving_stays_unsaved",
            changed_while_saving,
        ),
        Test::new(
            "page_files_there_already_are_asked_about_first",
            replace_pages,
        ),
        Test::new(
            "a_name_given_its_extension_is_asked_about_where_taken",
            replace_extended,
        ),
        Test::new(
            "a_new_document_without_changes_begins_at_once",
            new_unchanged,
        ),
        Test::new("a_new_document_with_changes_asks_first", new_changed),
        Test::new("closing_with_changes_asks_first", closing),
        Test::new("the_session_s_end_is_held_off_while_unsaved", inhibited),
        Test::new(
            "a_window_destroyed_while_its_save_dialog_waits_is_freed",
            destroyed_while_asking,
        ),
        Test::new("the_draft_brings_the_document_back", drafted),
        Test::new(
            "a_draft_that_cannot_be_read_is_left_alone",
            draft_unreadable,
        ),
        Test::new(
            "a_draft_that_cannot_be_written_leaves_the_document_whole",
            draft_unwritable,
        ),
        Test::new(
            "a_draft_of_no_place_is_said_in_the_window_and_the_document_saved",
            draft_of_no_place,
        ),
        Test::new(
            "a_change_made_while_the_draft_is_read_is_not_kept_over_it",
            changed_while_restoring,
        ),
        Test::new(
            "a_draft_whose_worker_ended_brings_nothing_back",
            draft_ended,
        ),
    ]
}

/// The first bytes of the file at `path`.
fn starts(path: &Path) -> Vec<u8> {
    let bytes =
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    bytes.into_iter().take(4).collect()
}

/// Saves `window`'s document at `path`, and waits until it is saved.
fn saved_at(window: &Window, path: &Path) {
    window.save_to(path);
    until("the document is saved", || !window.changed());
}

/// The signature of a PDF file.
const PDF: [u8; 4] = *b"%PDF";

/// The signature of a PNG file.
const PNG: [u8; 4] = [0x89, b'P', b'N', b'G'];

/// The signature of a JPEG file.
const JPEG: [u8; 3] = [0xff, 0xd8, 0xff];

/// Saved at a name ending in `.pdf`, the document is one PDF; the format
/// and the folder are remembered, and the changes are saved.
fn pdf() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    let directory = scratch("pdf-");
    let path = directory.path().join("letter.pdf");
    window
        .settings()
        .set_string(keys::SAVE_FORMAT, "image/png")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    saved_at(&window, &path);
    assert_eq!(starts(&path), PDF);
    assert_eq!(
        window.settings().string(keys::SAVE_FORMAT),
        "application/pdf"
    );
    assert_eq!(
        window.settings().string(keys::SAVE_DIRECTORY),
        gio::File::for_path(directory.path()).uri()
    );
    assert_eq!(entries(directory.path()), ["letter.pdf"]);
    window.destroy();
}

/// Requirement: a PDF says it was made at the window's clock's time, the
/// desktop's one system clock, in the machine's zone -- never at a reading
/// of GLib's own (decision 0331; clarity round 56, N56-1). Technique: a
/// window on a fixed clock in Berlin's zone, a document saved as a PDF.
/// Oracle: the PDF's XMP dates, which the one writer of PDFs writes from
/// the same moment as `/CreationDate` and `/ModDate` (`atomos-pdf-write`),
/// of 09:30:05 UTC on 2026-12-21: 10:30:05 in Berlin at an hour ahead.
fn pdf_dated() {
    let service = ScanService::serving(Script::one_scanner());
    let berlin =
        jiff::tz::TimeZone::get("Europe/Berlin").unwrap_or_else(|error| panic!("{}", said(&error)));
    let at: jiff::Timestamp = "2026-12-21T09:30:05Z"
        .parse()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let clock = SystemClock::fixed(at, std::time::Duration::ZERO, berlin, drop);
    let window = with_pages_by(&service, &[Shade::Blue], false, clock);
    let directory = scratch("dated-");
    let path = directory.path().join("letter.pdf");
    saved_at(&window, &path);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains(
            "<xmp:CreateDate>2026-12-21T10:30:05+01:00</xmp:CreateDate>\n\
             <xmp:ModifyDate>2026-12-21T10:30:05+01:00</xmp:ModifyDate>"
        ),
        "{text}"
    );
    window.destroy();
}

/// The names of the files in `directory`, sorted.
fn entries(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A file saved over keeps the permissions it had, and no partial file
/// is left beside it.
fn saved_over() {
    use std::os::unix::fs::PermissionsExt as _;
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let directory = scratch("saved-over-");
    let path = directory.path().join("letter.pdf");
    saved_at(&window, &path);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the file this test saved, given a mode to be kept"
    )]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.rotate-right", None);
    assert!(window.changed());
    saved_at(&window, &path);
    let mode = std::fs::metadata(&path)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(starts(&path), PDF);
    assert_eq!(entries(directory.path()), ["letter.pdf"]);
    window.destroy();
}

/// Whether `window` shows a toast.
fn toasted(window: &Window) -> bool {
    super::descendants(window.upcast_ref())
        .iter()
        .any(|widget| widget.type_().name() == "AdwToastWidget")
}

/// A change made while the document is saved is not taken as saved: the
/// document stays changed, and its draft is kept, holding the change.
fn changed_while_saving() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-saving-");
    let directory = root.path().join("draft");
    let scanning =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(directory.clone()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        scanning.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    scanned(&window, "single");
    drafted_until("the draft holds the page", &directory, || {
        draft_pages(&directory) == 1
    });
    let saved = scratch("saving-");
    let path = saved.path().join("letter.pdf");
    window.save_to(&path);
    WidgetExt::activate_action(&window, "win.rotate-right", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the save is answered", || toasted(&window));
    idle(&window);
    assert_eq!(starts(&path), PDF);
    assert!(window.changed());
    drafted_until("the draft holds the page turned", &directory, || {
        restored_at(&directory).is_ok_and(|pages| {
            pages
                .first()
                .is_some_and(|(page, _)| Some(page) == window.pages().first())
        })
    });
    window.destroy();
    scanning.finish();
    assert!(directory.join(DOCUMENT).join(INDEX).exists());
    assert_eq!(draft_pages(&directory), 1);
}

/// Several pages saved as PNG are a file each, numbered.
fn pngs() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green, Shade::Red], false);
    let directory = scratch("png-");
    let path = directory.path().join("pages.png");
    saved_at(&window, &path);
    for index in 0..3 {
        let named = export::indexed(&path, index, 3);
        assert_eq!(starts(&named), PNG, "{}", named.display());
    }
    assert!(!path.exists());
    assert_eq!(window.settings().string(keys::SAVE_FORMAT), "image/png");
    window.destroy();
}

/// A page saved as JPEG is one JPEG file, at the quality the settings say.
fn jpeg_saved() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Red], false);
    let directory = scratch("jpeg-");
    let rough = directory.path().join("rough.jpg");
    let fine = directory.path().join("fine.jpeg");
    window
        .settings()
        .set_int(keys::JPEG_QUALITY, 5)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    saved_at(&window, &rough);
    act(&window, "win.rotate-right", None);
    window
        .settings()
        .set_int(keys::JPEG_QUALITY, 100)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    saved_at(&window, &fine);
    for path in [&rough, &fine] {
        assert_eq!(starts(path)[..3], JPEG, "{}", path.display());
    }
    let length = |path: &Path| {
        std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .len()
    };
    assert!(length(&rough) < length(&fine));
    window.destroy();
}

/// A name that names no format is saved in the format last saved in, its
/// extension added.
fn unnamed_format() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Green], false);
    let directory = scratch("plain-");
    window
        .settings()
        .set_string(keys::SAVE_FORMAT, "image/png")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    saved_at(&window, &directory.path().join("plain"));
    assert_eq!(starts(&directory.path().join("plain.png")), PNG);
    assert!(!directory.path().join("plain").exists());
    window.destroy();
}

/// A document that cannot be written is said with what to do, and in the
/// journal as a warning, and keeps its changes; nothing half written is
/// left.
fn failed() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let directory = scratch("failed-");
    window.save_to(&directory.path().join("missing/letter.pdf"));
    assert_eq!(
        alert(&window),
        (text(advice::FAILED_TO_SAVE), text(advice::WRITE_FAILED))
    );
    let failure = journal::awaited(Sought::Message(&DOCUMENT_SCANNER_DOCUMENT_NOT_SAVED));
    assert_eq!(failure.priority, Priority::Warning);
    dismissed(&window);
    assert!(window.changed());
    assert_eq!(
        std::fs::read_dir(directory.path())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .count(),
        0
    );
    window.destroy();
}

/// A document of no pages saved as images is refused: there is nothing to
/// save.
fn empty() {
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    let directory = scratch("empty-");
    window.save_to(&directory.path().join("nothing.png"));
    assert_eq!(
        alert(&window),
        (text(advice::FAILED_TO_SAVE), text(advice::NOTHING_TO_SAVE))
    );
    dismissed(&window);
    window.destroy();
}

/// Save asks where, offering the document's first name in the format last
/// saved, in the Documents folder at first: cancelled, nothing is saved;
/// answered, the document is saved in the folder chosen, and the folder is
/// offered the next time.
fn save_dialog() {
    let documents = documents();
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let directory = scratch("dialog-");
    act(&window, "win.save", None);
    let offered = chooser_answered(gtk::ResponseType::Cancel, None, None);
    assert_eq!(
        offered.name,
        format!("{}.pdf", text(messages::SCANNED_DOCUMENT))
    );
    assert_eq!(offered.folder, Some(documents));
    assert!(window.changed());
    act(&window, "win.save", None);
    chooser_answered(gtk::ResponseType::Accept, Some(directory.path()), None);
    until("the document is saved", || !window.changed());
    let path = directory.path().join(&offered.name);
    assert_eq!(starts(&path), PDF);
    act(&window, "win.rotate-left", None);
    act(&window, "win.save", None);
    // A name of its own: GTK's chooser asks itself before it replaces one.
    let again = chooser_answered(gtk::ResponseType::Accept, None, Some("again.pdf"));
    assert_eq!(again.folder.as_deref(), Some(directory.path()));
    until("the document is saved again", || !window.changed());
    assert_eq!(starts(&directory.path().join("again.pdf")), PDF);
    assert_eq!(
        window.settings().string(keys::SAVE_DIRECTORY),
        gio::File::for_path(directory.path()).uri()
    );
    window.destroy();
}

/// Without a folder saved in and without a Documents folder named -- as
/// the display starts, before any test names one -- the save dialog is
/// given no first folder of its own: GTK's chooser begins in the working
/// directory, as it does without one (`switch_to_cwd`).
fn save_dialog_without_documents() {
    assert_eq!(
        glib::user_special_dir(glib::UserDirectory::Documents),
        None,
        "this test runs before any test names the Documents folder"
    );
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    act(&window, "win.save", None);
    let offered = chooser_answered(gtk::ResponseType::Cancel, None, None);
    assert_eq!(
        offered.folder,
        Some(std::env::current_dir().unwrap_or_else(|error| panic!("{}", said(&error))))
    );
    assert_eq!(
        offered.name,
        format!("{}.pdf", text(messages::SCANNED_DOCUMENT))
    );
    assert!(window.changed());
    window.destroy();
}

/// A page too wide for `GdkPixbuf`'s rows is refused before it is encoded.
fn too_wide_for_pixbuf() {
    let pixels = Pixels {
        width: 800_000_000,
        height: 0,
        colour: Colour::Rgb,
        samples: Vec::new(),
    };
    let refused = jpeg::Pixbuf
        .encode(&pixels, 75, 300)
        .err()
        .map(|error| error.to_string());
    assert_eq!(refused.as_deref(), Some("a row too long"));
}

/// The replace question of `window`, for the file `name`.
fn replace_asked(window: &Window, name: &str) {
    let dialog = dialog_of::<adw::AlertDialog>(window);
    assert_eq!(
        dialog.heading(),
        Some(messages::filled(messages::REPLACE_HEADING, &[name]).into())
    );
    assert_eq!(
        dialog.response_appearance("replace"),
        adw::ResponseAppearance::Destructive
    );
}

/// Saved as a PNG a page through the dialog, each page's file that is
/// there already is asked about: cancelled, nothing is written; replaced,
/// every page is.
fn replace_pages() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue, Shade::Green], false);
    window
        .settings()
        .set_string(keys::SAVE_FORMAT, "image/png")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let directory = scratch("replace-");
    let chosen = directory.path().join("pages.png");
    let first = export::indexed(&chosen, 0, 2);
    let second = export::indexed(&chosen, 1, 2);
    std::fs::write(&first, b"kept").unwrap_or_else(|error| panic!("{}", said(&error)));
    let first_name = first
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    act(&window, "win.save", None);
    chooser_answered(
        gtk::ResponseType::Accept,
        Some(directory.path()),
        Some("pages.png"),
    );
    replace_asked(&window, &first_name);
    respond(&window, &text(messages::CANCEL.message()));
    drained();
    assert_eq!(
        std::fs::read(&first).unwrap_or_else(|error| panic!("{}", said(&error))),
        b"kept"
    );
    assert!(!second.exists());
    assert!(window.changed());
    act(&window, "win.save", None);
    chooser_answered(
        gtk::ResponseType::Accept,
        Some(directory.path()),
        Some("pages.png"),
    );
    replace_asked(&window, &first_name);
    respond(&window, &text(messages::REPLACE.message()));
    until("the pages are saved", || !window.changed());
    for path in [&first, &second] {
        assert_eq!(starts(path), PNG, "{}", path.display());
    }
    window.destroy();
}

/// A name chosen without an extension is given the format's; where a file
/// of that name is there, it is asked about first. A name that is free is
/// saved at without a question.
fn replace_extended() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Red], false);
    let directory = scratch("extended-");
    let taken = directory.path().join("letter.pdf");
    std::fs::write(&taken, b"kept").unwrap_or_else(|error| panic!("{}", said(&error)));
    act(&window, "win.save", None);
    chooser_answered(
        gtk::ResponseType::Accept,
        Some(directory.path()),
        Some("letter"),
    );
    replace_asked(&window, "letter.pdf");
    respond(&window, &text(messages::REPLACE.message()));
    until("the document is saved", || !window.changed());
    assert_eq!(starts(&taken), PDF);
    act(&window, "win.rotate-right", None);
    act(&window, "win.save", None);
    chooser_answered(
        gtk::ResponseType::Accept,
        Some(directory.path()),
        Some("memo"),
    );
    until("the document is saved", || !window.changed());
    assert!(window.visible_dialog().is_none());
    assert_eq!(starts(&directory.path().join("memo.pdf")), PDF);
    window.destroy();
}

/// A new document of a document saved empties it at once.
fn new_unchanged() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Blue], false);
    let directory = scratch("new-");
    saved_at(&window, &directory.path().join("kept.pdf"));
    act(&window, "win.new-document", None);
    assert!(window.visible_dialog().is_none());
    assert_eq!(window.pages(), []);
    assert_eq!(
        window.items(),
        Vec::<atomos_document_scanner::page_item::PageItem>::new()
    );
    assert_eq!(window.stack_page(), "startup");
    // The status page and the document are states of one view, which
    // crossfade.
    let stack = super::descendants(window.upcast_ref())
        .into_iter()
        .find(|widget| {
            widget.is::<adw::ViewStack>() && widget.buildable_id().as_deref() == Some("stack")
        })
        .unwrap_or_else(|| panic!("the window has no stack"));
    assert_eq!(
        atomos_desktop_kit::motion::Transition::of(&stack),
        Some(atomos_desktop_kit::motion::Transition::Content)
    );
    window.destroy();
}

/// A new document of a document with changes asks first: cancelled, the
/// document stays; saved, it is saved and stays; discarded, it is emptied.
fn new_changed() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Green], false);
    let directory = scratch("new-changed-");
    act(&window, "win.new-document", None);
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    assert_eq!(
        dialog.heading().as_deref(),
        Some(text(messages::SAVE_CURRENT).as_str())
    );
    assert_eq!(dialog.body(), text(messages::CHANGES_LOST));
    assert_eq!(dialog.default_response().as_deref(), Some("save"));
    respond(&window, &text(messages::CANCEL.message()));
    assert_eq!(window.pages().len(), 1);
    act(&window, "win.new-document", None);
    respond(&window, &text(messages::SAVE.message()));
    chooser_answered(gtk::ResponseType::Accept, Some(directory.path()), None);
    until("the document is saved", || !window.changed());
    assert_eq!(window.pages().len(), 1);
    act(&window, "win.rotate-right", None);
    act(&window, "win.new-document", None);
    respond(&window, &text(messages::DISCARD.message()));
    assert_eq!(window.pages(), []);
    assert!(!window.changed());
    assert_eq!(window.stack_page(), "startup");
    window.destroy();
}

/// Closing a window whose document has changes asks first: cancelled, it
/// stays open; quit without saving, it closes; saved, it is saved, then
/// closes.
fn closing() {
    let service = ScanService::serving(Script::one_scanner());
    let window = with_pages(&service, &[Shade::Red], false);
    window.close();
    let dialog = dialog_of::<adw::AlertDialog>(&window);
    assert_eq!(
        dialog.heading().as_deref(),
        Some(text(messages::SAVE_BEFORE_QUITTING).as_str())
    );
    respond(&window, &text(messages::CANCEL.message()));
    assert!(window.is_visible());
    window.close();
    respond(&window, &text(messages::QUIT_WITHOUT_SAVING.message()));
    until("the window closes", || !window.is_visible());
    let window = with_pages(&service, &[Shade::Blue], false);
    let directory = scratch("closing-");
    window.close();
    respond(&window, &text(messages::SAVE.message()));
    chooser_answered(gtk::ResponseType::Accept, Some(directory.path()), None);
    until("the window closes once saved", || !window.is_visible());
    assert_eq!(
        std::fs::read_dir(directory.path())
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .count(),
        1
    );
}

/// While the document has changes not saved, the session holds its end
/// off for the Document Scanner, saying why, once; saved, it lets it go;
/// changed again and emptied, it holds and lets go again.
fn inhibited() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    let service = ScanService::serving(Script::one_scanner());
    let window = opened(&service);
    services.forget();
    let held = session::Inhibition {
        application: SCHEMA.word().to_owned(),
        why: text(messages::UNSAVED),
        flags: Reason::Unsaved.flags().bits(),
    };
    // GTK gives an inhibition back without waiting for the session
    // manager's answer (`gtk_application_impl_dbus_uninhibit`), so the test
    // before may have given its last one back still on its way: its coming
    // wakes the wait (measurement 0461).
    until("the session holds nothing of the tests before", || {
        services.held().is_empty()
    });
    scanned(&window, "single");
    scanned(&window, "single");
    until("the session holds the document's inhibition", || {
        services.held() == [held.clone()]
    });
    assert_eq!(services.inhibited(), std::slice::from_ref(&held));
    let directory = scratch("inhibited-");
    saved_at(&window, &directory.path().join("letter.pdf"));
    until("the session lets it go", || services.held().is_empty());
    act(&window, "win.rotate-right", None);
    until("the session holds it again", || {
        services.held() == [held.clone()]
    });
    act(&window, "win.new-document", None);
    respond(&window, &text(messages::DISCARD.message()));
    until("the session lets it go again", || {
        services.held().is_empty()
    });
    window.destroy();
}

/// Verifies: R23.15. Technique: state-transition. Oracle: observation.
/// A window destroyed with its document unsaved under its save dialog,
/// which still waits for an answer, is freed, and the session's end it
/// held off goes with it: the window is held weakly across each wait, as
/// the Text Editor's is (roadmap M0.351, measurement 0461; the session
/// manager's fake observes the session). A failed test's window, which
/// the harness destroys, so holds the session off for none of the tests
/// after it.
fn destroyed_while_asking() {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    let service = ScanService::serving(Script::one_scanner());
    services.forget();
    let window = with_pages(&service, &[Shade::Blue], false);
    let held = session::Inhibition {
        application: SCHEMA.word().to_owned(),
        why: text(messages::UNSAVED),
        flags: Reason::Unsaved.flags().bits(),
    };
    until("the session holds the document's inhibition", || {
        services.held() == [held.clone()]
    });
    act(&window, "win.save", None);
    let asking = Chooser::only();
    let freed = window.downgrade();
    // As a failed test's window goes: destroyed, and its test's hold of it
    // dropped, while the save dialog's answer is awaited.
    window.destroy();
    drop(window);
    until("the window is freed under its save dialog", || {
        freed.upgrade().is_none()
    });
    until("the session lets it go as the window goes", || {
        services.held().is_empty()
    });
    asking.answered(gtk::ResponseType::Cancel);
}

/// Runs the main loop until `done`, woken by what the draft's worker
/// writes into the document's draft in the store at `directory`. The
/// worker is a thread of its own and dispatches nothing on the main
/// context, so a monitor of the draft's directory tells the wait (the test
/// kit's `wait`); the directory is made first where the worker has not
/// made it yet, as the store makes it -- after the sweep, which ran as the
/// draft was opened.
fn drafted_until(what: &str, directory: &Path, done: impl Fn() -> bool) {
    let draft = directory.join(DOCUMENT);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&draft)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let monitor = gio::File::for_path(&draft)
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    monitor.connect_changed(|_, _, _, _| ());
    until(what, done);
    monitor.cancel();
}

/// The pages of the draft in the store at `directory`, as the draft reads
/// them back.
fn draft_pages(directory: &Path) -> usize {
    restored_at(directory).map_or(0, |pages| pages.len())
}

/// The pages of the draft in the store at `directory`, read back.
fn restored_at(directory: &Path) -> Result<Vec<Drafted>, drafting::Error> {
    drafting::restored(&Store::in_directory(directory.to_owned()))
}

/// A document scanned and turned is kept in its draft a moment later; a
/// window opened again on the draft takes its pages back, turned, with
/// their changes not saved, and keeps a page scanned then beside them; the
/// document saved, the draft is gone.
fn drafted() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-");
    let directory = root.path().join("draft");
    let scanning =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(directory.clone()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        scanning.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    scanned(&window, "single");
    scanned(&window, "single");
    super::select(&window, 0);
    act(&window, "win.rotate-right", None);
    drafted_until("the draft holds both pages turned", &directory, || {
        restored_at(&directory).is_ok_and(|pages| {
            pages.len() == 2
                && pages
                    .first()
                    .is_some_and(|(page, _)| Some(page) == window.pages().first())
        })
    });
    let before = window.pages();
    window.destroy();
    scanning.finish();
    let again = Scanning::at(service.socket()).drafting_in(Store::in_directory(directory.clone()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        again.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    assert_eq!(window.pages(), before);
    assert!(window.changed());
    assert_eq!(window.stack_page(), "document");
    scanned(&window, "single");
    drafted_until("the draft holds the third page", &directory, || {
        draft_pages(&directory) == 3
    });
    let saved = scratch("draft-saved-");
    saved_at(&window, &saved.path().join("letter.pdf"));
    window.destroy();
    again.finish();
    assert!(!directory.join(DOCUMENT).exists());
    assert_eq!(draft_pages(&directory), 0);
}

/// A draft whose index is no draft's is not taken: the window opens
/// empty, and the draft is left as it is until the document changes.
fn draft_unreadable() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-unreadable-");
    let index = root.path().join(DOCUMENT).join(INDEX);
    std::fs::create_dir_all(root.path().join(DOCUMENT))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::write(&index, b"no draft at all\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let scanning =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(root.path().to_owned()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        scanning.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    assert_eq!(window.pages(), []);
    assert!(!window.changed());
    window.destroy();
    scanning.finish();
    assert_eq!(
        std::fs::read(&index).unwrap_or_else(|error| panic!("{}", said(&error))),
        b"no draft at all\n"
    );
}

/// A draft whose directory cannot be made -- a file stands in its way --
/// is neither read nor kept, as the journal says; the document is scanned
/// and saved all the same.
fn draft_unwritable() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-unwritable-");
    let blocking = root.path().join("file");
    std::fs::write(&blocking, b"not a directory\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let scanning =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(blocking.join("draft")));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        scanning.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    assert_eq!(window.pages(), []);
    scanned(&window, "single");
    act(&window, "win.rotate-right", None);
    saved_at(&window, &root.path().join("letter.pdf"));
    window.destroy();
    scanning.finish();
    assert_eq!(starts(&root.path().join("letter.pdf")), PDF);
    assert!(blocking.is_file());
}

/// Verifies: R22.13; the coordinator's ruling of 2026-12-28, one rule for
/// an app with no state directory. Technique: fault injection -- the
/// draft's store of no place. Oracle: specification -- the window says in
/// a banner that the scanned pages are not kept until they are saved, and
/// why, in the store's words; the document is scanned and saved all the
/// same, and no other window shows the banner.
fn draft_of_no_place() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-of-no-place-");
    let scanning = Scanning::at(service.socket()).drafting_in(Store::nowhere());
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        scanning.clone(),
        super::clock(),
    );
    window.present();
    idle(&window);
    let unkept = messages::filled(
        messages::PAGES_UNKEPT,
        &[&said(&atomos_drafts::Error::Unplaced)],
    );
    assert_eq!(revealed_banners(&window), [unkept]);
    scanned(&window, "single");
    saved_at(&window, &root.path().join("letter.pdf"));
    window.destroy();
    scanning.finish();
    assert_eq!(starts(&root.path().join("letter.pdf")), PDF);
    let kept =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(root.path().join("drafts")));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        kept.clone(),
        super::clock(),
    );
    window.present();
    idle(&window);
    assert_eq!(revealed_banners(&window), Vec::<String>::new());
    window.destroy();
    kept.finish();
}

/// The titles of the banners `window` reveals.
fn revealed_banners(window: &Window) -> Vec<String> {
    descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::Banner>().ok())
        .filter(adw::Banner::is_revealed)
        .map(|banner| banner.title().to_string())
        .collect()
}

/// A change made while the draft is read back -- before the window has
/// taken its pages -- asks nothing of the draft: the pages read back are
/// the document, and the draft keeps them.
fn changed_while_restoring() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-restoring-");
    let directory = root.path().join("draft");
    let first = Scanning::at(service.socket()).drafting_in(Store::in_directory(directory.clone()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        first.clone(),
        super::clock(),
    );

    window.present();
    idle(&window);
    scanned(&window, "single");
    drafted_until("the draft holds the page", &directory, || {
        draft_pages(&directory) == 1
    });
    window.destroy();
    first.finish();
    let again = Scanning::at(service.socket()).drafting_in(Store::in_directory(directory.clone()));
    let window = Window::new(
        &registered(),
        &fresh_settings(),
        again.clone(),
        super::clock(),
    );

    assert!(window.is_busy());
    window.reorder("reverse");
    window.present();
    idle(&window);
    assert_eq!(window.pages().len(), 1);
    assert!(window.changed());
    window.destroy();
    again.finish();
    assert_eq!(draft_pages(&directory), 1);
}

/// A draft whose worker has ended answers nothing: the window opens empty.
fn draft_ended() {
    let service = ScanService::serving(Script::one_scanner());
    let root = scratch("draft-ended-");
    let scanning =
        Scanning::at(service.socket()).drafting_in(Store::in_directory(root.path().join("draft")));
    scanning.finish();
    let window = Window::new(&registered(), &fresh_settings(), scanning, super::clock());
    window.present();
    idle(&window);
    assert_eq!(window.pages(), []);
    assert!(!window.changed());
    window.destroy();
}
