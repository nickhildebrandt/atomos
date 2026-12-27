// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Text Editor reads and saves, and what it refuses, so that a
//! person's text is never changed or lost without a word: files in foreign
//! encodings read right, the part of roadmap M22.350's corpus this needs,
//! written here as bytes, for the tree holds no file that is not UTF-8
//! (C-LANGUAGE-1) -- a German letter in Windows-1252 with the euro sign,
//! an en dash, German quotation marks and an apostrophe, the characters
//! ISO 8859-1 and 8859-15 read as controls; two lines in UTF-16 with its
//! byte order mark, as Windows' Notepad writes "Unicode" -- and the
//! encoding read said as such; a save in an encoding that cannot hold a
//! character asked first; a folder, a pipe, a socket, a device and a
//! picture refused before they are read, in an encoding chosen too; a NUL
//! the look at a file's start does not see shown as its code; and a file
//! the person may not write said read-only before a key is typed.

use std::cell::Cell;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::rc::Rc;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::completed;
use atomos_text_editor::consent::Consent;
use atomos_text_editor::document::Document;
use atomos_text_editor::page::Page;
use atomos_text_editor::properties::Properties;
use atomos_text_editor::window::Window;
use atomos_text_editor_model::encoding;

use super::{
    bytes, drained, opened, page, respond, revealed_banners, said, scratch, text_of, until, window,
    windows,
};

/// The tests of this part.
pub(super) fn encoding_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_letter_in_windows_1252_is_read_right_and_its_encoding_named",
            windows_1252,
        ),
        Test::new("notes_in_utf_16_with_their_mark_are_read_right", utf16),
        Test::new(
            "notes_in_utf_16_cut_inside_a_letter_show_their_bytes_as_codes",
            utf16_cut,
        ),
        Test::new(
            "a_save_in_an_encoding_without_a_character_asks_first",
            unencodable,
        ),
        Test::new(
            "a_folder_a_pipe_a_socket_a_device_and_a_picture_are_refused_unretried",
            not_documents,
        ),
        Test::new(
            "a_file_the_person_may_not_write_is_marked_read_only_before_typing",
            read_only,
        ),
        Test::new(
            "every_byte_survives_an_open_and_a_save_in_a_de_ja_and_zh_session",
            every_byte_kept,
        ),
        Test::new(
            "a_file_showing_codes_is_open_read_only_and_never_saved_over",
            codes_read_only,
        ),
        Test::new(
            "a_file_read_last_and_not_writable_has_one_bar_for_both",
            last_resort_read_only,
        ),
        Test::new(
            "an_address_of_the_administrator_s_is_refused_with_why",
            administrator_refused,
        ),
        Test::new(
            "a_gzip_of_text_is_read_and_a_tar_gz_refused",
            archives_refused,
        ),
        Test::new(
            "utf_16_without_its_mark_is_refused_until_chosen",
            unmarked_utf16,
        ),
        Test::new(
            "the_model_s_tables_hold_what_iconv_writes",
            tables_are_iconv_s,
        ),
        Test::new(
            "a_nul_after_the_bytes_looked_at_is_shown_as_its_code",
            late_nul,
        ),
        Test::new(
            "a_consent_to_read_again_holds_for_its_own_unchanged_document_alone",
            consent_held,
        ),
    ]
}

/// The properties of `window`'s visible page.
fn properties_of(window: &Window) -> Properties {
    let properties = Properties::new();
    properties.set_page(Some(&page(window)));
    properties
}

/// A German letter in Windows-1252, as Python's `cp1252` codec writes it.
const LETTER: &[u8] =
    b"Liebe Ada,\nanbei die Rechnung \xfcber 5\x80 \x96 \x84Danke\x93, sagt\x92s.\n";

/// Two lines in UTF-16, little-endian with its byte order mark, as
/// Python's `utf-16` codec writes them.
const NOTES: &[u8] = b"\xff\xfeG\x00r\x00\xfc\x00\xdf\x00e\x00\n\x00z\x00w\x00e\x00i\x00t\x00e\x00 \x00Z\x00e\x00i\x00l\x00e\x00\n\x00";

/// The German letter in Windows-1252 is read in it, the legacy set of the
/// test's locale (C.UTF-8, which Windows gives no code page, read as
/// Windows-1252), without a bar; the properties say "Read as", and "Saved
/// as" once it is saved. Oracle: the WHATWG encoding standard's
/// index-windows-1252, 0x80 U+20AC, 0x84 U+201E, 0x92 U+2019, 0x93
/// U+201C, 0x96 U+2013.
fn windows_1252() {
    let scratch = scratch();
    let window = window();
    for byte in [0x80, 0x84, 0x92, 0x93, 0x96] {
        assert!(LETTER.contains(&byte), "the letter holds no {byte:#x}");
    }
    let (page, _) = opened(&window, scratch.path(), "letter.txt", LETTER);
    let document = page.document();
    assert_eq!(
        text_of(&document),
        "Liebe Ada,\nanbei die Rechnung \u{fc}ber 5\u{20ac} \u{2013} \u{201e}Danke\u{201c}, sagt\u{2019}s."
    );
    assert_eq!(document.charset(), "WINDOWS-1252");
    assert!(!document.had_error());
    let properties = properties_of(&window);
    assert_eq!(
        properties.encoding_name(),
        "Read as Western European (Windows-1252)"
    );
    let saving = document.clone();
    completed("the save", async move { saving.save(None).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        properties.encoding_name(),
        "Saved as Western European (Windows-1252)"
    );
    assert_eq!(
        bytes(&scratch.path().join("letter.txt")),
        LETTER,
        "the letter saved unchanged is not the letter read"
    );
    window.destroy();
}

/// The notes in UTF-16 are read by their mark, though their text holds a
/// NUL byte for every letter of ASCII. Oracle: the text Python wrote.
fn utf16() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "notes.txt", NOTES);
    let document = page.document();
    assert_eq!(text_of(&document), "Gr\u{fc}\u{df}e\nzweite Zeile");
    assert_eq!(document.charset(), "UTF-16");
    assert!(!document.had_error());
    window.destroy();
}

/// Notes a UTF-16 mark names, cut inside their last letter, are no UTF-16
/// the mark's set reads: no other set is theirs, so each byte that is no
/// UTF-8 is shown as its code, and said; read in UTF-16 chosen by the
/// person, they are refused, not read without their last byte, the text
/// left as it was. Oracle: UTF-16's code units are two bytes
/// each (Unicode 16.0, section 3.9), so seven bytes end inside one; the
/// codes as GtkSourceView's fallback writes them.
fn utf16_cut() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "cut.txt", b"\xff\xfeh\x00i\x00=");
    let document = page.document();
    assert_eq!(text_of(&document), "\\FF\\FEh\\00i\\00=");
    assert_eq!(document.charset(), "UTF-8");
    assert!(document.shows_codes());
    assert!(!document.last_resort());
    assert_eq!(super::pages::info_shown(&page).as_deref(), Some("encoding"));
    document.set_modified(false);
    let reading = document.clone();
    let chosen = completed("the read in UTF-16", async move {
        reading
            .load_in(super::pages::consented(&reading), None, Some("UTF-16"))
            .await
            .map(|_| ())
    });
    assert!(
        chosen
            .as_ref()
            .is_err_and(|error| error.matches(gio::IOErrorEnum::PartialInput)),
        "{chosen:?}"
    );
    assert_eq!(
        text_of(&document),
        "\\FF\\FEh\\00i\\00=",
        "the refused read changed the text"
    );
    document.set_modified(false);
    window.destroy();
}

/// iconv's answer to the euro sign, U+20AC, as UTF-8 converted to
/// ISO-8859-1: the input's bytes, the set, and what iconv writes -- none,
/// it refuses (ISO 8859-1 is Unicode's first 256 code points). Written
/// once from glibc 2.41's iconv, the converter the program reads and
/// GtkSourceView's saver writes through, on 2026-12-29.
const EURO_IN_LATIN1: (&[u8], &str, Option<&[u8]>) = (b"\xe2\x82\xac", "ISO-8859-1", None);

/// A euro sign saved as ISO-8859-1 asks first, naming how many characters
/// cannot be written: Cancel writes nothing, "Save as UTF-8" saves in it;
/// the document itself refuses such a save, made without the question.
/// Oracle: iconv's refusal of U+20AC in ISO-8859-1, frozen
/// ([`EURO_IN_LATIN1`]); the file's bytes.
fn unencodable() {
    let (euro, set, written) = EURO_IN_LATIN1;
    assert_eq!(euro, "\u{20ac}".as_bytes());
    assert_eq!(set, encoding::ISO_8859_1.charset);
    assert_eq!(
        encoding::holds(&encoding::ISO_8859_1, '\u{20ac}'),
        Some(written.is_some()),
        "the model's table and iconv differ on the euro sign in Latin-1"
    );
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("price.txt");
    let (page, _) = opened(&window, scratch.path(), "price.txt", b"price\n");
    let document = page.document();
    document.set_text("5 \u{20ac} and 7 \u{20ac}");
    document.set_charset("ISO-8859-1".to_owned());
    assert_eq!(document.unencodable(), 2);
    let saving = document.clone();
    let refused = completed("the save unasked", async move { saving.save(None).await });
    assert!(
        refused.as_ref().is_err_and(|error| {
            error.matches(gio::IOErrorEnum::InvalidData)
                && error.message() == "2 characters cannot be written in ISO-8859-1"
        }),
        "{refused:?}"
    );
    let saved = saving_by_hand(&page);
    let question = alert(&window);
    assert_eq!(question.heading().as_deref(), Some("Save as UTF-8?"));
    assert_eq!(
        question.body().as_str(),
        "2 characters cannot be written in ISO-8859-1. UTF-8 holds every character."
    );
    assert_eq!(question.default_response().as_deref(), Some("utf-8"));
    respond(&question, "_Cancel");
    until("the save cancelled", || saved.get() == Some(false));
    assert_eq!(bytes(&path), b"price\n");
    assert!(document.is_modified());
    assert_eq!(document.charset(), "ISO-8859-1");
    let saved = saving_by_hand(&page);
    respond(&alert(&window), "Save as _UTF-8");
    until("the save as UTF-8", || {
        saved.get() == Some(true) && !document.busy()
    });
    assert_eq!(bytes(&path), "5 \u{20ac} and 7 \u{20ac}\n".as_bytes());
    assert_eq!(document.charset(), "UTF-8");
    assert!(!document.is_modified());
    window.destroy();
}

/// Starts saving `page` as its Save does; whether it saved, once it ended.
fn saving_by_hand(page: &Page) -> Rc<Cell<Option<bool>>> {
    let saved = Rc::new(Cell::new(None));
    let told = Rc::clone(&saved);
    let page = page.clone();
    glib::spawn_future_local(async move { told.set(Some(page.save().await)) });
    saved
}

/// The alert shown over `window`.
pub(super) fn alert(window: &Window) -> adw::AlertDialog {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the alert shown", || {
        window
            .visible_dialog()
            .is_some_and(|dialog| dialog.is::<adw::AlertDialog>())
    });
    window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert shown"))
}

/// The failure `window`'s visible page shows once its read of `path`
/// ended, and whether Retry is offered beside it.
fn failure_of(window: &Window, path: &Path) -> (String, bool) {
    failure_of_file(window, &gio::File::for_path(path))
}

/// The failure of opening `file` in `window`, and whether Retry is offered.
fn failure_of_file(window: &Window, file: &gio::File) -> (String, bool) {
    let file = file.clone();
    windows().open(window, &file, None);
    until("the refusal", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.file().is_some_and(|shown| shown.equal(&file))
                && document.had_error()
                && !document.busy()
        })
    });
    let page = page(window);
    let failure = page
        .document()
        .failure()
        .unwrap_or_else(|| panic!("no failure kept"));
    let retry = super::descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
        .find(|button| button.action_name().as_deref() == Some("page.retry"))
        .unwrap_or_else(|| panic!("no Retry"));
    (failure.message().to_owned(), retry.is_visible())
}

/// What is no regular file is refused by its kind, and bytes that are not
/// text by their type, before a byte is shown, and none offers Retry,
/// which would find the same. Oracle: the file's type as `stat(2)` says it
/// (`S_ISDIR`, `S_ISFIFO`, `S_ISSOCK`, `S_ISCHR`), and the PNG signature
/// (PNG, section 5.2), whose fifth byte onwards holds a NUL.
fn not_documents() {
    let scratch = scratch();
    let window = window();
    let folder = scratch.path().join("folder.txt");
    std::fs::create_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let pipe = scratch.path().join("pipe.txt");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        pipe.as_path(),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let socket = scratch.path().join("socket.txt");
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let device = Path::new("/dev/null");
    let picture = scratch.path().join("picture.png");
    std::fs::write(
        &picture,
        [
            0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R',
        ],
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let kind = |path: &Path| {
        std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .file_type()
    };
    assert!(kind(&folder).is_dir());
    assert!(kind(&pipe).is_fifo());
    assert!(kind(&socket).is_socket());
    assert!(kind(device).is_char_device());
    for (path, said_of) in [
        (folder.as_path(), "A folder cannot be opened as a document"),
        (
            pipe.as_path(),
            "A named pipe cannot be opened as a document",
        ),
        (socket.as_path(), "A socket cannot be opened as a document"),
        (device, "A device cannot be opened as a document"),
    ] {
        let (failure, retried) = failure_of(&window, path);
        assert_eq!(failure, said_of, "{}", path.display());
        assert!(!retried, "Retry offered for {}", path.display());
    }
    let (failure, retried) = failure_of(&window, &picture);
    assert!(
        failure.starts_with("This file is not text (")
            && failure != "This file is not text (unknown type)",
        "{failure}"
    );
    assert!(!retried, "Retry offered for a picture");
    for (path, said_of) in [
        (
            pipe.as_path(),
            "A named pipe cannot be opened as a document",
        ),
        (picture.as_path(), "This file is not text ("),
    ] {
        let document =
            Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(path));
        let reading = document.clone();
        let Err(failure) = completed("the read in an encoding chosen", async move {
            reading
                .load_in(super::pages::consented(&reading), None, Some("ISO-8859-1"))
                .await
        }) else {
            panic!("{} read in an encoding chosen", path.display())
        };
        assert!(
            failure.message().starts_with(said_of),
            "{}: {}",
            path.display(),
            failure.message()
        );
        assert_eq!(text_of(&document), "");
    }
    drop(listener);
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// Every byte but NUL, which makes a file no text, on one line ended by
/// CR LF -- the one line end, so that the saver, which writes every line's
/// end as the document's, writes it back as it was.
fn every_byte() -> Vec<u8> {
    let mut bytes: Vec<u8> = (1..=u8::MAX)
        .filter(|byte| !matches!(byte, b'\n' | b'\r'))
        .collect();
    bytes.extend(b"\r\n");
    bytes
}

/// Requirement: the coordinator's ruling of 2026-12-28 on the review's
/// finding 1: a file of every byte value survives an open and a save
/// unchanged, in a German, a Japanese and a Chinese session -- read in the
/// session's legacy set where it reads it, else in ISO 8859-1, the last
/// resort, said in the bar and the properties. Technique: the reading's
/// decisions for each session's locale (`encoding::legacy`,
/// `encoding::reading`, `encoding::after`) held to iconv's answers, frozen
/// ([`EVERY_BYTE_IN_LEGACY`]), and
/// the whole open and save in this process's session (C.UTF-8, whose
/// legacy set is Windows-1252, which has no 0x81). Oracle: the file's
/// bytes, read back.
fn every_byte_kept() {
    let every = every_byte();
    let sniffed = encoding::sniff(&every);
    for (locale, (set, read)) in ["de_DE.UTF-8", "ja_JP.UTF-8", "zh_CN.UTF-8"]
        .into_iter()
        .zip(EVERY_BYTE_IN_LEGACY)
    {
        let legacy = encoding::legacy(locale);
        let Some(encoding::Reading::Converted(first)) = encoding::reading(sniffed, false, legacy)
        else {
            panic!("{locale}: not converted from its legacy set")
        };
        assert_eq!(first.charset, set, "{locale}: another legacy set");
        assert!(
            !read,
            "{locale}: no frozen text of every byte read in {set}"
        );
        // Refused by its legacy set, the file is read in the last resort,
        // ISO 8859-1, each byte the character of its value, and written
        // back so: Unicode's first 256 code points are ISO 8859-1's.
        let encoding::Reading::Converted(last) = encoding::after(sniffed) else {
            panic!("{locale}: no last resort")
        };
        assert_eq!(last.charset, encoding::ISO_8859_1.charset);
        let written: Vec<u8> = encoding::latin1(&every)
            .chars()
            .map(|character| u8::try_from(u32::from(character)))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|error| panic!("{locale}: {}", said(&error)));
        assert_eq!(written, every, "{locale}: read in {set}, not written back");
    }
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("every.bin.txt");
    let (page, _) = opened(&window, scratch.path(), "every.bin.txt", &every);
    let document = page.document();
    assert_eq!(document.charset(), "ISO-8859-1");
    assert!(document.last_resort());
    assert!(!document.shows_codes());
    assert_eq!(
        properties_of(&window).encoding_name(),
        "Read as Western European (ISO-8859-1)"
    );
    assert_eq!(super::pages::info_shown(&page).as_deref(), Some("encoding"));
    let saving = document.clone();
    completed("the save", async move { saving.save(None).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(bytes(&path), every, "a byte changed by an open and a save");
    window.destroy();
}

/// Requirement: the coordinator's ruling on U+0000 of 2026-12-29: opening
/// and saving a file never changes it, a zero byte included; where GTK's
/// buffer cannot hold a character, the file opens read-only, says why, and
/// is never saved over. A text whose bytes are shown as their codes -- a
/// file a UTF-8 mark names, whose other bytes are not UTF-8, and a zero
/// byte -- is marked read-only before a key is typed, takes no typing, and
/// a save, by hand or by the document, writes nothing over its file. Its
/// info bar says so, with Save a Copy, and no banner beside it says it
/// again until the bar is closed (the coordinator's ruling of 2026-12-30:
/// one bar, not two); the properties' encoding row, which chooses the
/// encoding, says the whole of it. Technique: state transition. Oracle:
/// the file's bytes.
fn codes_read_only() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("marked.txt");
    let original = b"\xef\xbb\xbfcaf\xe9\x00\n";
    let (page, _) = opened(&window, scratch.path(), "marked.txt", original);
    let document = page.document();
    assert!(document.shows_codes());
    assert_eq!(super::pages::info_shown(&page).as_deref(), Some("encoding"));
    assert_eq!(revealed_banners(&page), Vec::<String>::new());
    assert!(
        super::descendants(page.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
            .any(|button| button.is_visible()
                && button.action_name().as_deref() == Some("page.save-as")),
        "the bar offers no Save a Copy"
    );
    assert_eq!(
        properties_of(&window).encoding_name(),
        "The file, read as Unicode (UTF-8), holds bytes that cannot be shown as characters, \
         such as a zero byte, so they are shown as their codes, such as \\00, and the file \
         is open read-only and never saved over."
    );
    let before = text_of(&document);
    page.view().emit_insert_at_cursor("typed ");
    drained();
    assert_eq!(
        text_of(&document),
        before,
        "typed into a text showing codes"
    );
    // A save by hand, as of a text changed meanwhile, writes nothing: the
    // alert says why, and the file holds its bytes, the zero among them.
    document.set_modified(true);
    let saved = saving_by_hand(&page);
    let refusal = alert(&window);
    assert!(
        refusal
            .body()
            .contains("is open read-only and never saved over"),
        "{}",
        refusal.body()
    );
    respond(&refusal, "_Close");
    until("the save refused", || saved.get() == Some(false));
    assert_eq!(bytes(&path), original);
    let saving = document.clone();
    let refused = completed(
        "the save over the file",
        async move { saving.save(None).await },
    );
    assert!(refused.is_err_and(|error| error.matches(gio::IOErrorEnum::ReadOnly)));
    assert_eq!(bytes(&path), original);
    page.activate_action("page.dismiss-info", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        revealed_banners(&page),
        vec!["You can read this file but not change it".to_owned()],
        "the bar closed, the banner says it"
    );
    document.set_modified(false);
    window.destroy();
}

/// The coordinator's ruling of 2026-12-30: the read-only banner and the
/// encoding bar never both take height over the text. A file the person
/// may not write, read in the last resort, has its encoding bar say both
/// -- the encoding read, and that the file may be read but not changed --
/// with Save a Copy, and no banner beside it until the bar is closed.
/// Technique: state transition, a file of [`every_byte`], which this
/// process's session reads in the last resort, of mode 0444. Oracle: the
/// bar and the banners shown, by their words, and `access(2)`'s `W_OK`.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn last_resort_read_only() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("fixed.bin.txt");
    std::fs::write(&path, every_byte()).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let writable = atomos_syscall::fs::accessat(
        atomos_syscall::fs::CWD,
        path.as_path(),
        atomos_syscall::fs::Access::WRITE_OK,
        atomos_syscall::fs::AtFlags::empty(),
    )
    .is_ok();
    let file = gio::File::for_path(&path);
    windows().open(&window, &file, None);
    until("the file read", || {
        window.visible_page().is_some_and(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&file))
                && !page.document().busy()
                && page.document().char_count() > 0
        })
    });
    let page = page(&window);
    let document = page.document();
    assert!(
        !writable,
        "a file of mode 0444 is writable for this process (root's, which may \
         write any file): the read-only state cannot be tested here"
    );
    assert!(document.read_only());
    assert!(document.last_resort());
    assert_eq!(super::pages::info_shown(&page).as_deref(), Some("encoding"));
    assert_eq!(revealed_banners(&page), Vec::<String>::new());
    let labels: Vec<gtk::Label> = super::descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(WidgetExt::is_visible)
        .collect();
    assert!(
        labels.iter().any(|label| label
            .label()
            .starts_with("No encoding of this file was found")),
        "the bar does not name the encoding read"
    );
    assert!(
        labels
            .iter()
            .any(|label| label.label() == "You can read this file but not change it"),
        "the bar does not say the file is read-only"
    );
    assert!(
        super::descendants(page.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::Button>().ok())
            .any(|button| button.is_visible()
                && button.action_name().as_deref() == Some("page.save-as")),
        "the bar offers no Save a Copy"
    );
    page.activate_action("page.dismiss-info", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        revealed_banners(&page),
        vec!["You can read this file but not change it".to_owned()],
        "the bar closed, the banner says it"
    );
    window.destroy();
}

/// An `admin://` address is refused before `GVfs` is asked, with a sentence
/// that says why, and no Retry. Oracle: the coordinator's ruling's words.
fn administrator_refused() {
    let window = window();
    let (failure, retried) = failure_of_file(&window, &gio::File::for_uri("admin:///etc/hosts"));
    assert_eq!(
        failure,
        "The Text Editor does not open files as the administrator: the system\u{2019}s own come from its configuration"
    );
    assert!(!retried);
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// GtkSourceView's loader unpacks gzip: a gzip of text is read, a tar
/// packed by gzip -- its own content type, a subclass of gzip -- is
/// refused as not text. Oracle: the text packed, as `GzipCompressor`
/// packs it; the tar's type as GIO's shared MIME database names it.
fn archives_refused() {
    let scratch = scratch();
    let window = window();
    let packed = gzipped(b"packed text\n");
    let (page, _) = opened(&window, scratch.path(), "notes.txt.gz", &packed);
    assert_eq!(text_of(&page.document()), "packed text");
    let archive = scratch.path().join("bundle.tar.gz");
    std::fs::write(&archive, &packed).unwrap_or_else(|error| panic!("{}", said(&error)));
    let (failure, retried) = failure_of(&window, &archive);
    assert!(failure.starts_with("This file is not text ("), "{failure}");
    assert!(!retried);
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// `text` packed by gzip.
fn gzipped(text: &[u8]) -> Vec<u8> {
    let compressor = gio::ZlibCompressor::new(gio::ZlibCompressorFormat::Gzip, -1);
    let stream =
        gio::ConverterOutputStream::new(&gio::MemoryOutputStream::new_resizable(), &compressor);
    stream
        .write_all(text, gio::Cancellable::NONE)
        .and_then(|(_, partial)| partial.map_or(Ok(()), Err))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    stream
        .close(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    stream
        .base_stream()
        .downcast::<gio::MemoryOutputStream>()
        .unwrap_or_else(|_| panic!("no memory stream"))
        .steal_as_bytes()
        .to_vec()
}

/// Two letters in UTF-16 without a byte order mark hold a NUL each, and
/// are refused as not text; chosen as UTF-16LE by the person, they read.
/// Oracle: UTF-16LE's code units, `h` 0x68 0x00 and `i` 0x69 0x00.
fn unmarked_utf16() {
    let scratch = scratch();
    let path = scratch.path().join("unmarked.txt");
    std::fs::write(&path, b"h\0i\0").unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = Document::for_file(&scratch.path().join("drafts"), &gio::File::for_path(&path));
    let reading = document.clone();
    let Err(failure) = completed("the read", async move {
        reading.load(super::pages::consented(&reading), None).await
    }) else {
        panic!("UTF-16 without its mark read as text unchosen")
    };
    assert!(
        failure.message().starts_with("This file is not text ("),
        "{}",
        failure.message()
    );
    let reading = document.clone();
    completed("the read in UTF-16LE", async move {
        reading
            .load_in(super::pages::consented(&reading), None, Some("UTF-16LE"))
            .await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(text_of(&document), "hi");
    assert!(document.charset_chosen());
}

/// Whether iconv reads the file of every byte ([`every_byte`]) in the
/// legacy set of a German, a Japanese and a Chinese session, in that
/// order: none does. Written once from glibc 2.41's iconv, on 2026-12-29.
const EVERY_BYTE_IN_LEGACY: [(&str, bool); 3] =
    [("WINDOWS-1252", false), ("CP932", false), ("GBK", false)];

/// What iconv writes in each offered single-byte set, of the characters
/// of the planes' first 12,288 code points and their last 4,096: how many
/// it writes, and the FNV-1a hash (64 bits) of their code points, each as
/// four bytes, least significant first, in ascending order. Written once
/// from glibc 2.41's iconv, the converter the program reads and
/// GtkSourceView's saver writes through, on 2026-12-29.
const WRITTEN_BY_ICONV: [(&str, usize, u64); 36] = [
    ("ISO-8859-1", 256, 0x8084_b7f6_c938_af25),
    ("ISO-8859-15", 256, 0x1242_2d27_e37c_6790),
    ("IBM850", 256, 0x69c4_5fec_db11_2019),
    ("WINDOWS-1252", 251, 0xda1d_3984_3b82_76de),
    ("ISO-8859-2", 256, 0x95bf_9ae3_2eaa_2b32),
    ("IBM852", 256, 0x78e0_19ef_bd37_262a),
    ("WINDOWS-1250", 251, 0xb452_9373_50ab_08d6),
    ("ISO-8859-3", 249, 0xfa93_f9dc_70bd_4e7f),
    ("ISO-8859-4", 256, 0xf950_45ce_a32f_8980),
    ("ISO-8859-13", 256, 0x3e8f_9109_558c_2962),
    ("WINDOWS-1257", 244, 0x80a5_8258_fccf_7840),
    ("ISO-8859-10", 256, 0x4875_6ee6_8d19_59eb),
    ("ISO-8859-14", 256, 0x4629_7306_8d99_8537),
    ("ISO-8859-16", 256, 0x43c4_b36a_87ae_0460),
    ("ISO-8859-5", 256, 0x1778_8ef0_4d9a_9dce),
    ("IBM855", 256, 0x2c65_f92f_cb65_d1b6),
    ("ISO-IR-111", 256, 0x5170_89ca_618d_bd55),
    ("WINDOWS-1251", 255, 0xc606_c359_81c3_1093),
    ("KOI8-R", 256, 0x6507_5280_7aa1_5776),
    ("CP866", 256, 0xad08_2d5c_d7fc_02cd),
    ("KOI8U", 256, 0x5c22_91f0_c8d3_8f97),
    ("ISO-8859-7", 253, 0x26cf_fa77_7b8c_37b0),
    ("WINDOWS-1253", 239, 0xed9e_b74a_9065_5e94),
    ("ISO-8859-9", 256, 0xa41a_a5bb_b312_5de8),
    ("IBM857", 253, 0x04eb_6b19_76b2_b530),
    ("WINDOWS-1254", 249, 0x76c3_6614_fc08_5cf8),
    ("IBM862", 256, 0xbdae_540a_78e7_2f50),
    ("WINDOWS-1255", 267, 0xc607_fa7a_4fe5_123d),
    ("ISO-8859-8", 220, 0x7af7_9dbd_9cb3_9195),
    ("ISO-8859-6", 211, 0xf3ec_8c8c_523f_1094),
    ("IBM864", 250, 0x7bca_dee2_c1da_b5c9),
    ("WINDOWS-1256", 256, 0x88c7_7d7f_c83c_2090),
    ("ARMSCII-8", 249, 0x9e4f_9a03_ea8a_21a5),
    ("GEORGIAN-ACADEMY", 256, 0x26b2_70c2_c1b1_f51f),
    ("TIS-620", 215, 0x781f_1a67_93f2_bc6f),
    ("VISCII", 256, 0xd4b6_185f_d087_3c14),
];

/// The FNV-1a hash (64 bits) of `characters`' code points, each as four
/// bytes, least significant first.
fn hashed(characters: impl Iterator<Item = char>) -> u64 {
    characters
        .flat_map(|character| u32::from(character).to_le_bytes())
        .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

/// The model's table of each single-byte set holds exactly the
/// characters iconv writes in it, for every character of the planes'
/// first 12,288 code points and their last 4,096 -- where every
/// character of these sets lies. Oracle: iconv's answers, frozen
/// ([`WRITTEN_BY_ICONV`]).
fn tables_are_iconv_s() {
    let characters = (0..0x3000_u32)
        .chain(0xf000..0x1_0000)
        .filter_map(char::from_u32);
    let characters: Vec<char> = characters.collect();
    let mut tabled: Vec<&str> = encoding::OFFERED
        .iter()
        .filter(|offered| {
            !offered.holds_every_character() && encoding::holds(offered, 'a').is_some()
        })
        .map(|offered| offered.charset)
        .collect();
    tabled.sort_unstable();
    let mut frozen = WRITTEN_BY_ICONV.map(|(charset, _, _)| charset);
    frozen.sort_unstable();
    assert_eq!(
        tabled, frozen,
        "the offered single-byte sets are not the frozen ones"
    );
    let mut differing = Vec::new();
    for (charset, count, hash) in WRITTEN_BY_ICONV {
        let offered = encoding::find(charset).unwrap_or_else(|| panic!("{charset} not offered"));
        let held = || {
            characters
                .iter()
                .copied()
                .filter(|character| encoding::holds(&offered, *character) == Some(true))
        };
        if (held().count(), hashed(held())) != (count, hash) {
            differing.push(charset);
        }
    }
    assert_eq!(differing, Vec::<&str>::new());
}

/// A file in Windows-1252 whose NUL comes after the bytes looked at for
/// one is read, the NUL shown as its code, as GtkSourceView's loader shows
/// it: GTK's text buffer takes no NUL, and a text set with one would be
/// refused whole. Oracle: the bytes written; `g_utf8_validate`'s refusal
/// of a NUL within its length, as GLib's manual states.
fn late_nul() {
    let scratch = scratch();
    let window = window();
    let mut bytes = b"caf\xe9\n".to_vec();
    bytes.extend(std::iter::repeat_n(b'a', encoding::HEAD));
    bytes.extend(b"\0end\n");
    let (page, _) = opened(&window, scratch.path(), "late.txt", &bytes);
    let document = page.document();
    let text = text_of(&document);
    assert!(
        text.starts_with("caf\u{e9}\naaa"),
        "{}",
        text.chars().take(8).collect::<String>()
    );
    assert!(text.ends_with("a\\00end"), "the NUL not shown as its code");
    assert_eq!(document.charset(), "WINDOWS-1252");
    assert!(document.shows_codes());
    document.set_modified(false);
    window.destroy();
}

/// A consent given because a document had nothing to lose allows no read
/// of another document, nor of its own once it was changed: the read is
/// refused, the text left as it is. Oracle: the texts typed and read.
fn consent_held() {
    let scratch = scratch();
    let window = window();
    let (first, _) = opened(&window, scratch.path(), "first.txt", b"first\n");
    let (second, _) = opened(&window, scratch.path(), "second.txt", b"second\n");
    let (first, second) = (first.document(), second.document());
    second.insert_at_cursor("typed ");
    let refuses = |document: &Document, consent: Consent| {
        let reading = document.clone();
        match completed("the read refused", async move {
            reading.reload(consent, None).await
        }) {
            Ok(_) => panic!("a read allowed by a consent that does not hold"),
            Err(error) => assert!(
                error.matches(gio::IOErrorEnum::InvalidArgument),
                "{}",
                said(&error)
            ),
        }
    };
    let given = Consent::unchanged(&first).unwrap_or_else(|| panic!("the first is changed"));
    refuses(&second, given);
    assert_eq!(text_of(&second), "typed second");
    let given = Consent::unchanged(&first).unwrap_or_else(|| panic!("the first is changed"));
    first.insert_at_cursor("typed ");
    refuses(&first, given);
    assert_eq!(text_of(&first), "typed first");
    // The first read's API takes a consent too (the review's finding 4).
    let other = Document::new(&scratch.path().join("drafts"));
    let given = Consent::unchanged(&other).unwrap_or_else(|| panic!("changed"));
    let reading = first.clone();
    let Err(error) = completed("the load refused", async move {
        reading.load(given, None).await
    }) else {
        panic!("a load allowed by another document's consent")
    };
    assert!(
        error.matches(gio::IOErrorEnum::InvalidArgument),
        "{}",
        said(&error)
    );
    assert_eq!(text_of(&first), "typed first");
    first.set_modified(false);
    second.set_modified(false);
    window.destroy();
}

/// A file the person may not write is said read-only as it opens, in a
/// banner whose button saves a copy, and takes no typing; a copy saved
/// elsewhere is theirs to change. Oracle: `access(2)`'s `W_OK` on the
/// file, as a process that may write any file -- root's -- is told it may.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn read_only() {
    let scratch = scratch();
    let window = window();
    let path = scratch.path().join("fixed.txt");
    std::fs::write(&path, "fixed\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let writable = atomos_syscall::fs::accessat(
        atomos_syscall::fs::CWD,
        path.as_path(),
        atomos_syscall::fs::Access::WRITE_OK,
        atomos_syscall::fs::AtFlags::empty(),
    )
    .is_ok();
    let file = gio::File::for_path(&path);
    windows().open(&window, &file, None);
    until("the file read", || {
        window.visible_page().is_some_and(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&file))
                && !page.document().busy()
                && page.document().char_count() > 0
        })
    });
    let page = page(&window);
    let document = page.document();
    assert!(
        !writable,
        "a file of mode 0444 is writable for this process (root's, which may \
         write any file): the read-only state cannot be tested here"
    );
    assert!(document.read_only());
    assert_eq!(
        revealed_banners(&page),
        vec!["You can read this file but not change it".to_owned()]
    );
    let banner = super::descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<adw::Banner>().ok())
        .find(adw::Banner::is_revealed)
        .unwrap_or_else(|| panic!("no banner"));
    assert_eq!(banner.button_label().as_deref(), Some("Save a _Copy"));
    assert_eq!(banner.action_name().as_deref(), Some("page.save-as"));
    page.view().emit_insert_at_cursor("typed ");
    drained();
    assert_eq!(text_of(&document), "fixed", "typed into a read-only file");
    assert!(!document.is_modified());
    let copy = scratch.path().join("copy.txt");
    let saving = document.clone();
    let target = gio::File::for_path(&copy);
    completed("the copy", async move { saving.save(Some(&target)).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        !document.read_only(),
        "the copy is not the person's to change"
    );
    assert_eq!(revealed_banners(&page), Vec::<String>::new());
    page.view().emit_insert_at_cursor("typed ");
    assert_eq!(text_of(&document), "typed fixed");
    document.set_modified(false);
    window.destroy();
}
