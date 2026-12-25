// SPDX-License-Identifier: GPL-3.0-or-later

//! The session restored and written: a start restores the windows and pages
//! a session file names, deletes the drafts no one needs, and sets a file it
//! cannot read aside with every draft kept; files open from the command
//! line, from the open popover and again after closing, taking their draft,
//! cursor, language and encoding; drafts wait for the auto-save delay and
//! never follow a failed load; quitting writes every draft and the session
//! last, and says when it cannot; the history is cleared and forgotten, and
//! honours the desktop's privacy setting.
//!
//! Each test keeps a session of its own under a scratch directory, joined to
//! the application, so that the process's own session is left as it was.

use std::cell::Cell;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr as _;
use std::time::Duration;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::main_loop::until_unsettled;
use atomos_desktop_testkit::picture;
use atomos_journal::Priority;
use atomos_text_editor::application::Windows;
use atomos_text_editor::document::Document;
use atomos_text_editor::messages;
use atomos_text_editor::page::Page;
use atomos_text_editor::recent::Recent;
use atomos_text_editor::session::{REFUSED_FILE_NAME, Session, WRITE_PAUSE};
use atomos_text_editor::settings::{SCHEMA, keys};
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::{
    self as model, Draft, DraftId, Encoding, Language, LanguageId, Position, Selection, Size,
    State, Title, Uri,
};
use sourceview5::prelude::*;

use super::{
    activate, fresh_settings, half_read, of_type, read_begun, registered, respond,
    revealed_banners, said, scratch, settled, text_of, until,
};

/// The tests of this part.
pub(super) fn restoring_tests() -> Vec<Test> {
    vec![
        Test::new("the_session_file_restores_its_windows_and_pages", restored),
        Test::new(
            "a_session_file_that_cannot_be_read_is_set_aside_and_its_drafts_kept",
            refused,
        ),
        Test::new(
            "a_session_file_that_cannot_be_asked_about_is_refused_not_taken_for_none",
            unasked,
        ),
        Test::new("a_second_start_waits_for_the_first", started_twice),
        Test::new("a_session_not_kept_neither_restores_nor_writes", not_kept),
        Test::new(
            "an_activation_presents_the_window_the_session_has",
            activation_presents,
        ),
        Test::new("the_command_line_opens_files_and_standard_input", command),
        Test::new(
            "a_file_opens_with_its_draft_cursor_language_and_encoding",
            opened_from_command_line,
        ),
        Test::new(
            "a_document_whose_load_failed_writes_no_draft",
            failed_load_no_draft,
        ),
        Test::new("an_entry_of_the_open_popover_opens", recent_opened),
        Test::new(
            "closed_pages_are_reopened_and_remembered",
            reopened_and_remembered,
        ),
        Test::new("quitting_writes_every_draft_and_the_session_last", quit),
        Test::new("a_window_s_folder_is_restored_and_rewritten", folder_kept),
        Test::new(
            "quitting_waits_for_the_draft_being_written",
            quit_waits_for_draft,
        ),
        Test::new("a_draft_undone_back_to_its_file_is_deleted", undone_to_file),
        Test::new(
            "a_draft_undone_back_to_its_file_is_deleted_as_its_page_closes",
            undone_then_closed,
        ),
        Test::new(
            "a_draft_undone_back_to_its_file_is_deleted_as_the_program_quits",
            undone_then_quit,
        ),
        Test::new(
            "a_draft_undone_back_to_its_file_is_deleted_as_its_window_closes",
            undone_then_window_closed,
        ),
        Test::new(
            "the_last_window_closed_is_restored_with_its_pages",
            last_window_restored,
        ),
        Test::new(
            "the_autosave_waits_for_a_document_being_read",
            autosave_waits_for_reading,
        ),
        Test::new(
            "standard_input_left_open_holds_neither_window_nor_application",
            standard_input_left_open,
        ),
        Test::new(
            "a_file_opened_in_an_encoding_is_read_as_any_file_is",
            opened_in_encoding,
        ),
        Test::new(
            "drafts_the_full_list_cannot_take_are_kept_and_said",
            full_draft_list,
        ),
        Test::new(
            "a_draft_listed_once_the_list_has_room_lets_the_program_quit",
            listed_once_room,
        ),
        Test::new(
            "a_session_that_cannot_be_written_says_so_at_quit",
            unsaved_at_quit,
        ),
        Test::new(
            "the_history_is_cleared_and_entries_forgotten",
            history_forgotten,
        ),
        Test::new(
            "the_languages_used_most_are_offered_first",
            frequent_languages_first,
        ),
        Test::new("recent_files_not_remembered_are_not_written", privacy),
        Test::new(
            "without_restore_pages_only_a_crash_is_restored",
            restore_off,
        ),
        Test::new(
            "a_document_that_outlives_its_session_is_left_alone",
            outlived_session,
        ),
    ]
    .into_iter()
    .chain(reading_tests())
    .collect()
}

/// The tests of drafts and pages while their documents are read.
fn reading_tests() -> Vec<Test> {
    vec![
        Test::new("a_draft_still_being_read_is_kept_at_quit", still_reading),
        Test::new("a_draft_half_read_is_kept_whole_at_quit", half_read_at_quit),
        Test::new(
            "a_draft_is_not_written_over_while_its_document_is_read_or_read_in_part",
            draft_kept_while_reading,
        ),
        Test::new(
            "standard_input_is_drafted_once_read_with_no_edit",
            standard_input_drafted,
        ),
        Test::new(
            "text_typed_during_a_read_is_drafted_once_the_read_ends",
            typed_while_reading,
        ),
        Test::new(
            "text_typed_while_a_read_finds_nothing_is_modified_and_drafted",
            typed_into_nothing,
        ),
        Test::new(
            "the_part_read_of_a_file_gone_since_is_kept_drafted_and_said",
            remnant_kept,
        ),
        Test::new(
            "a_remnant_s_draft_read_back_is_said_to_be_one_again",
            remnant_restored,
        ),
        Test::new(
            "a_read_begun_as_a_draft_is_written_is_not_drafted",
            read_begun_while_drafting,
        ),
        Test::new(
            "a_document_read_in_part_saved_elsewhere_keeps_its_draft_and_its_lock",
            partial_saved_elsewhere,
        ),
        Test::new(
            "an_empty_page_read_again_is_kept_at_quit",
            read_again_at_quit,
        ),
        Test::new(
            "a_second_read_begun_while_one_runs_is_refused",
            second_read_refused,
        ),
    ]
}

/// The draft of the restored page with a file.
const FIRST_DRAFT: &str = "11111111-1111-4111-8111-111111111111";
/// The draft of the restored page without a file.
const PAGE_DRAFT: &str = "22222222-2222-4222-8222-222222222222";
/// The draft the session lists for the open popover.
const LISTED_DRAFT: &str = "33333333-3333-4333-8333-333333333333";
/// A draft no page and no list names.
const UNUSED_DRAFT: &str = "44444444-4444-4444-8444-444444444444";
/// The draft of a page whose file is gone.
const MISSING_DRAFT: &str = "55555555-5555-4555-8555-555555555555";
/// The draft of a page without a file whose draft is gone.
const NOTHING_DRAFT: &str = "66666666-6666-4666-8666-666666666666";
/// The draft of the only page of a window whose file is gone.
const OTHER_DRAFT: &str = "77777777-7777-4777-8777-777777777777";
/// The draft of the restored page of the window in front.
const SECOND_DRAFT: &str = "88888888-8888-4888-8888-888888888888";
/// A draft found beside a session file that cannot be read.
const ORPHAN_DRAFT: &str = "99999999-9999-4999-8999-999999999999";
/// A draft of a file, listed by the session.
const FILE_DRAFT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

/// What a session file that is no JSON holds.
const BROKEN: &[u8] = b"{ broken";

/// Every window of the application destroyed, its documents marked saved
/// first: the window a session picks is then one of its own.
fn cleared() {
    for window in registered().windows() {
        if let Some(editor) = window.downcast_ref::<Window>() {
            for page in editor.pages() {
                page.document().set_modified(false);
            }
        }
        window.destroy();
    }
    settled();
}

/// A session of the test's own under `directory`, joined to the
/// application, kept and restoring pages as asked; no other window open.
fn own(directory: &Path, kept: bool, restore_pages: bool) -> Windows {
    cleared();
    let session = Session::new(&gio::Settings::new(SCHEMA), directory);
    session.set_application(&registered());
    session.set_kept(kept);
    session.set_restore_pages(restore_pages);
    Windows::new(&session, &crate::fixture("file-actions"))
}

/// The session of `windows` ended: kept no longer, so that no write of its
/// outlives the test, and its windows destroyed with their documents marked
/// saved.
fn session_ended(windows: &Windows) {
    windows.session().set_kept(false);
    for window in windows.list() {
        for page in window.pages() {
            page.document().set_modified(false);
        }
        window.destroy();
    }
    settled();
}

/// The preferences with the shortest auto-save delay, one second.
fn quick_drafts() {
    fresh_settings()
        .set_uint(keys::AUTO_SAVE_DELAY, 1)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Writes `contents` to `path`, its directory made first.
fn written_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    std::fs::write(path, contents).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The address of `path` as the session keeps it.
fn uri(path: &Path) -> Uri {
    Uri::from_str(&gio::File::for_path(path).uri())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The draft identifier `word`.
fn draft(word: &str) -> DraftId {
    DraftId::from_str(word).unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The position at `line` and `column`, from zero.
const fn position_at(line: u32, column: u32) -> Position {
    Position { line, column }
}

/// A page of a session file: its file, its draft, its cursor, and whether
/// it is the one its window shows.
fn kept_page(file: Option<&Path>, draft_id: &str, cursor: Position, active: bool) -> model::Page {
    model::Page {
        uri: file.map(uri),
        draft: draft(draft_id),
        encoding: None,
        language: None,
        selection: Selection {
            insert: cursor,
            bound: cursor,
        },
        active,
    }
}

/// A window of a session file of `pages`.
fn kept_window(size: Option<Size>, active: bool, pages: Vec<model::Page>) -> model::Window {
    model::Window {
        size,
        maximised: false,
        active,
        folder: None,
        pages,
    }
}

/// Writes `state` as the session file under `directory`.
fn write_state(directory: &Path, state: &State) {
    let json = state
        .json()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    written_file(&directory.join(model::FILE_NAME), &json);
}

/// The session file under `directory`, where it is there and read.
fn read_state(directory: &Path) -> Option<State> {
    std::fs::read(directory.join(model::FILE_NAME))
        .ok()
        .and_then(|bytes| model::read(&bytes).ok())
}

/// The pages of every window of `windows`.
fn pages(windows: &Windows) -> Vec<Page> {
    windows.list().iter().flat_map(Window::pages).collect()
}

/// The document of `windows` whose draft is `draft_id`.
fn of_draft(windows: &Windows, draft_id: &str) -> Option<Document> {
    pages(windows)
        .into_iter()
        .map(|page| page.document())
        .find(|document| document.draft_id() == draft_id)
}

/// Runs the main context through the read of `document` its page began:
/// a page's read starts as the context runs after the page is made, so
/// that a document not busy yet may not have begun it.
fn read_through(document: &Document) {
    until_unsettled("the read begun", || document.loading());
    until("the read ended", || !document.busy());
}

/// The page of `windows` that shows `path`.
fn page_of_file(windows: &Windows, path: &Path) -> Option<Page> {
    let file = gio::File::for_path(path);
    pages(windows).into_iter().find(|page| {
        page.document()
            .file()
            .is_some_and(|shown| shown.equal(&file))
    })
}

/// The document of `windows` that shows `path`, read and not empty.
fn read_file(windows: &Windows, path: &Path) -> Option<Document> {
    page_of_file(windows, path)
        .map(|page| page.document())
        .filter(|document| !document.busy() && document.char_count() > 0)
}

/// The open popover's entries of the session of `windows`.
fn listed_recents(windows: &Windows) -> Vec<Recent> {
    let recents = windows.session().recents();
    (0..recents.n_items())
        .filter_map(|index| recents.item(index).and_downcast::<Recent>())
        .collect()
}

/// The entry of the open popover of `windows` for `path`.
fn listed_file(windows: &Windows, path: &Path) -> Option<Recent> {
    let file = gio::File::for_path(path);
    listed_recents(windows)
        .into_iter()
        .find(|recent| recent.file().is_some_and(|known| known.equal(&file)))
}

/// The newest window of `windows`.
fn newest(windows: &Windows) -> Window {
    windows
        .list()
        .pop()
        .unwrap_or_else(|| panic!("the session has no window"))
}

/// Where `mark` is in `document`: its line and its offset in the line,
/// from zero.
fn mark_at(document: &Document, mark: &gtk::TextMark) -> (i32, i32) {
    let iter = document.iter_at_mark(mark);
    (iter.line(), iter.line_offset())
}

/// Closes `page` of `window`, which holds no unsaved text.
fn close(window: &Window, page: &Page) {
    let tab_view = window.tab_view();
    tab_view.close_page(&tab_view.page(page));
    settled();
}

/// Runs the main loop for `delay`: a timer of that delay or less queued
/// before has fired.
fn waited(delay: Duration) {
    let passed = Rc::new(Cell::new(false));
    let flag = passed.clone();
    glib::timeout_add_local_once(delay, move || flag.set(true));
    until("the delay", || passed.get());
}

/// The alert `window` shows: its heading and its body.
fn session_alert(window: &Window) -> (adw::AlertDialog, String, String) {
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the alert", || window.visible_dialog().is_some());
    let dialog = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("the dialog is no alert"));
    let heading = dialog.heading().unwrap_or_default().to_string();
    let body = dialog.body().to_string();
    (dialog, heading, body)
}

/// Waits for the journal's entry of a quit's session write that failed:
/// the quit says it as an error, and the session's writes while it runs as
/// warnings, so that the next error said is the quit's, however many of
/// those came before or after it.
#[track_caller]
fn unwritten_at_quit() {
    let error = Priority::Error.level().to_string();
    let unwritten = journal::awaited(Sought::Field("PRIORITY", &error));
    assert!(
        unwritten.message().starts_with("writing the session: "),
        "{}",
        unwritten.message()
    );
}

/// Writes the files, the drafts and the session file [`restored`] reads:
/// the files under `scratch`, the session under `kept`; the paths of the
/// two files that open.
fn restorable(scratch: &Path, kept: &Path) -> (PathBuf, PathBuf) {
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let first = scratch.join("first.txt");
    let second = scratch.join("second.txt");
    let missing = scratch.join("missing.txt");
    written_file(&first, b"one\ntwo\nthree\n");
    written_file(&second, b"second\nline\n");
    written_file(&drafts.join(PAGE_DRAFT), b"draft page\n");
    written_file(&drafts.join(LISTED_DRAFT), b"listed\n");
    written_file(&drafts.join(UNUSED_DRAFT), b"unused\n");
    written_file(&drafts.join("stray"), b"stray\n");
    written_file(
        &drafts.join(format!(
            "{}{:016x}",
            atomos_text_editor_model::session::DRAFT_STAGING,
            0xc07_u64
        )),
        b"cut short\n",
    );
    let mut chosen = kept_page(Some(&first), FIRST_DRAFT, position_at(1, 2), true);
    chosen.selection.bound = position_at(1, 3);
    chosen.encoding =
        Some(Encoding::from_str("UTF-8").unwrap_or_else(|error| panic!("{}", said(&error))));
    chosen.language = Some(Language::Plain);
    let mut maximised = kept_window(
        Size::new(640, 480),
        false,
        vec![
            chosen,
            kept_page(Some(&missing), MISSING_DRAFT, position_at(0, 0), false),
            kept_page(None, NOTHING_DRAFT, position_at(0, 0), false),
            // Past the text: the cursor goes to its end.
            kept_page(None, PAGE_DRAFT, position_at(99, 99), false),
        ],
    );
    maximised.maximised = true;
    let mut state = State {
        default_window_size: Size::new(500, 400),
        shutdown: true,
        ..State::default()
    };
    state.windows = vec![
        // Past the end of a line that is not the last.
        kept_window(
            Size::new(700, 500),
            true,
            vec![kept_page(
                Some(&second),
                SECOND_DRAFT,
                position_at(0, 99),
                false,
            )],
        ),
        maximised,
        kept_window(
            None,
            false,
            vec![kept_page(
                Some(&missing),
                OTHER_DRAFT,
                position_at(0, 0),
                false,
            )],
        ),
    ];
    let title = Title::from_str("Listed").unwrap_or_else(|error| panic!("{}", said(&error)));
    state
        .drafts
        .stash(Draft {
            id: draft(LISTED_DRAFT),
            title: Some(title),
            uri: None,
            stashed: 100,
            remnant: false,
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(kept, &state);
    (first, second)
}

/// A session file of three windows, the one in front first: a start opens
/// it last; each page whose file is there or that has a draft opens with its
/// cursor, encoding and language, the shown one raised; a window left
/// without pages gets a new document; the windows take their sizes; the
/// drafts no one names are deleted, and the listed ones offered.
fn restored() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let (first, second) = restorable(scratch.path(), &kept);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the session restored", || {
        windows.list().len() == 3
            && of_draft(&windows, PAGE_DRAFT)
                .is_some_and(|document| text_of(&document) == "draft page")
            && read_file(&windows, &first).is_some()
            && read_file(&windows, &second).is_some()
    });
    let restored = windows.list();
    let [front, emptied, last] = restored.as_slice() else {
        panic!("{} windows were restored", restored.len());
    };
    // The window that was maximised, its pages in their order.
    let ids: Vec<String> = front
        .pages()
        .iter()
        .map(|page| page.document().draft_id())
        .collect();
    assert_eq!(
        ids,
        [FIRST_DRAFT, PAGE_DRAFT],
        "the pages without file or draft are left out"
    );
    let shown = super::page(front).document();
    assert_eq!(
        shown.draft_id(),
        FIRST_DRAFT,
        "the page shown before is raised"
    );
    assert_eq!(text_of(&shown), "one\ntwo\nthree");
    assert_eq!(mark_at(&shown, &shown.get_insert()), (1, 2));
    assert_eq!(mark_at(&shown, &shown.selection_bound()), (1, 3));
    assert_eq!(shown.charset(), "UTF-8");
    assert_eq!(shown.language_choice(), Some(Language::Plain));
    let drafted = of_draft(&windows, PAGE_DRAFT).unwrap_or_else(|| panic!("no draft page"));
    assert_eq!(
        mark_at(&drafted, &drafted.get_insert()),
        (0, 10),
        "the cursor is at the end"
    );
    assert!(drafted.is_modified(), "a draft's text is unsaved");
    assert_eq!(front.default_size(), (640, 480));
    until("the window maximised", || front.is_maximized());
    // The window whose page is gone has a new document, of the size given.
    let blank = emptied.pages();
    assert_eq!(blank.len(), 1);
    assert!(
        blank
            .iter()
            .all(|page| page.document().is_draft() && page.document().char_count() == 0)
    );
    assert_eq!(emptied.default_size(), (500, 400));
    // The window in front is opened last.
    let in_front = super::page(last).document();
    assert_eq!(in_front.draft_id(), SECOND_DRAFT);
    assert_eq!(
        mark_at(&in_front, &in_front.get_insert()),
        (0, 6),
        "the end of its line"
    );
    assert_eq!(last.default_size(), (700, 500));
    // The drafts no one names are gone; the others stay.
    assert!(!drafts.join(UNUSED_DRAFT).exists());
    assert!(
        !drafts
            .join(format!(
                "{}{:016x}",
                atomos_text_editor_model::session::DRAFT_STAGING,
                0xc07_u64
            ))
            .exists(),
        "a write cut short stays"
    );
    assert!(
        drafts.join("stray").exists(),
        "a file of no draft's name is deleted"
    );
    assert!(drafts.join(LISTED_DRAFT).exists());
    assert!(drafts.join(PAGE_DRAFT).exists());
    let offered = listed_recents(&windows);
    assert_eq!(offered.len(), 1);
    assert!(offered.iter().all(|recent| {
        recent.draft_id().as_deref() == Some(LISTED_DRAFT)
            && recent.title() == "Listed"
            && recent.is_modified()
    }));
    // A maximised window closing leaves the size a new window is given.
    for page in front.pages() {
        page.document().set_modified(false);
    }
    front.close();
    until("the session written without it", || {
        read_state(&kept).is_some_and(|state| state.windows.len() == 1)
    });
    assert_eq!(
        read_state(&kept).and_then(|state| state.default_window_size),
        Size::new(500, 400)
    );
    session_ended(&windows);
}

/// The kind of a file and its length, to know it again.
fn fingerprint(path: &Path) -> Option<(bool, u64)> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|metadata| (metadata.is_dir(), metadata.len()))
}

/// Makes a session file longer than a session can be, without its bytes.
fn too_large(file: &Path) {
    let length = u64::try_from(model::LARGEST_FILE + 1).unwrap_or(u64::MAX);
    std::fs::File::create(file)
        .and_then(|made| made.set_len(length))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Makes a session file that is no JSON.
fn broken(file: &Path) {
    written_file(file, BROKEN);
}

/// Makes a session file that cannot be read: a directory.
fn unreadable_session(file: &Path) {
    written_file(&file.join("inside"), b"x");
}

/// Makes a session file that is a link to itself, which GIO tells as a
/// broken link: its bytes cannot be read.
fn looping_session(file: &Path) {
    std::os::unix::fs::symlink(model::FILE_NAME, file)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A session file too large, broken, unreadable or whose information
/// cannot be asked for is set aside, replacing one refused before, and not
/// written over; no draft is deleted, each being offered in the open
/// popover and opened again from it. Where it cannot be set aside, it
/// stays, and still no draft is deleted; no session is written over it,
/// until it can be set aside.
fn refused() {
    for make in [
        too_large as fn(&Path),
        broken,
        unreadable_session,
        looping_session,
    ] {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        let drafts = kept.join(model::DRAFTS_DIRECTORY);
        let file = kept.join(model::FILE_NAME);
        let aside = kept.join(REFUSED_FILE_NAME);
        written_file(&drafts.join(ORPHAN_DRAFT), b"orphan\n");
        written_file(&drafts.join("stray"), b"stray\n");
        written_file(&aside, b"refused before\n");
        make(&file);
        let made = fingerprint(&file);
        let windows = own(&kept, true, true);
        windows.activate();
        until("the session started", || windows.list().len() == 1);
        // The started session is written a write's pause later, in the
        // refused file's place, so the test waits for that write: a look
        // before it holds only while the main loop reaches the look within
        // the pause, which a loaded machine does not (§5d rule 45). Every
        // refused file is one no session reads, so a session read there is
        // the one written, not the refused file.
        until("the session written in the refused file's place", || {
            read_state(&kept).is_some()
        });
        assert_eq!(fingerprint(&aside), made, "the refused file is set aside");
        assert!(drafts.join(ORPHAN_DRAFT).exists() && drafts.join("stray").exists());
        let offered = listed_recents(&windows);
        let [orphan] = offered.as_slice() else {
            panic!("{} entries are offered", offered.len());
        };
        assert_eq!(orphan.draft_id().as_deref(), Some(ORPHAN_DRAFT));
        assert_eq!(orphan.title(), messages::translated(messages::NEW_DOCUMENT));
        let window = newest(&windows);
        windows.open_recent(&window, orphan);
        until("the orphan opened", || {
            of_draft(&windows, ORPHAN_DRAFT).is_some_and(|document| text_of(&document) == "orphan")
        });
        session_ended(&windows);
    }
    // A directory in the way of the aside: the file stays where it is.
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let file = kept.join(model::FILE_NAME);
    written_file(&kept.join(REFUSED_FILE_NAME).join("inside"), b"x");
    written_file(
        &kept.join(model::DRAFTS_DIRECTORY).join(ORPHAN_DRAFT),
        b"orphan\n",
    );
    broken(&file);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    assert_eq!(std::fs::read(&file).ok().as_deref(), Some(BROKEN));
    assert!(kept.join(REFUSED_FILE_NAME).join("inside").exists());
    assert!(
        kept.join(model::DRAFTS_DIRECTORY)
            .join(ORPHAN_DRAFT)
            .exists()
    );
    assert_eq!(listed_recents(&windows).len(), 1, "the draft is offered");
    waited(WRITE_PAUSE * 3 / 2);
    assert_eq!(
        std::fs::read(&file).ok().as_deref(),
        Some(BROKEN),
        "the refused file was written over"
    );
    std::fs::remove_dir_all(kept.join(REFUSED_FILE_NAME))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    windows.session().clear_history();
    until("the refused file set aside and the session written", || {
        std::fs::read(kept.join(REFUSED_FILE_NAME)).ok().as_deref() == Some(BROKEN)
            && read_state(&kept).is_some()
    });
    session_ended(&windows);
}

/// A session file whose information cannot be asked for -- its folder is
/// reached through a link that loops -- is refused rather than taken for
/// no session: it is not written over, and once it can be reached, it is
/// set aside before the session is written.
fn unasked() {
    let scratch = scratch();
    let real = scratch.path().join("real");
    let kept = scratch.path().join("kept");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state
        .history
        .visit(&uri(&scratch.path().join("kept.txt")), 100);
    write_state(&real, &state);
    let before = std::fs::read(real.join(model::FILE_NAME)).ok();
    std::os::unix::fs::symlink("kept", &kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    assert!(
        listed_recents(&windows).is_empty(),
        "a session that could not be read was read"
    );
    std::fs::remove_file(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::os::unix::fs::symlink("real", &kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    windows.session().clear_history();
    until("the session set aside and written", || {
        kept.join(REFUSED_FILE_NAME).exists() && read_state(&kept).is_some()
    });
    assert_eq!(
        std::fs::read(kept.join(REFUSED_FILE_NAME)).ok(),
        before,
        "the session file was written over"
    );
    session_ended(&windows);
}

/// Two activations at once start the session once: the second waits for
/// the first, and one after the start only shows the window.
fn started_twice() {
    let scratch = scratch();
    let windows = own(scratch.path(), true, true);
    windows.activate();
    windows.activate();
    until("the session started", || !windows.list().is_empty());
    waited(WRITE_PAUSE * 3 / 10);
    windows.activate();
    settled();
    assert_eq!(windows.list().len(), 1, "the session was started twice");
    assert_eq!(pages(&windows).len(), 1);
    session_ended(&windows);
}

/// An activation -- a launcher's `Activate`, which GIO hands the
/// application's handler (decision 0239) -- presents the window the
/// session has, hidden or shown, and opens no other.
fn activation_presents() {
    let scratch = scratch();
    let windows = own(scratch.path(), false, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    window.set_visible(false);
    windows.activate();
    until("the window presented", || window.is_visible());
    assert_eq!(
        windows.list().len(),
        1,
        "an activation opened another window"
    );
    session_ended(&windows);
}

/// A session not kept restores no window of its file and writes neither
/// drafts nor the file; quitting it closes each window after asking about
/// its unsaved documents.
fn not_kept() {
    quick_drafts();
    let scratch = scratch();
    let listed_file = scratch.path().join("listed.txt");
    written_file(&listed_file, b"listed\n");
    let state = State {
        windows: vec![kept_window(
            None,
            true,
            vec![kept_page(
                Some(&listed_file),
                FIRST_DRAFT,
                position_at(0, 0),
                true,
            )],
        )],
        ..State::default()
    };
    write_state(scratch.path(), &state);
    let before = std::fs::read(scratch.path().join(model::FILE_NAME)).ok();
    let windows = own(scratch.path(), false, true);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let document = super::page(&window).document();
    assert!(
        document.is_draft() && document.char_count() == 0,
        "the session file's page was restored"
    );
    document.insert_at_cursor("unsaved");
    windows.quit();
    let (dialog, heading, _) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SAVE_CHANGES));
    dialog.close();
    settled();
    assert_eq!(
        windows.list().len(),
        1,
        "the window closed though cancelled"
    );
    document.set_modified(false);
    window.close();
    until("the window closed", || windows.list().is_empty());
    waited(WRITE_PAUSE * 3 / 2);
    assert_eq!(
        std::fs::read(scratch.path().join(model::FILE_NAME)).ok(),
        before
    );
    assert!(!scratch.path().join(model::DRAFTS_DIRECTORY).exists());
    session_ended(&windows);
    fresh_settings();
}

/// Files of the command line open in the window in front, or in a new one
/// where asked, and a folder in its folder pane; a file open already is
/// raised; standard input becomes a document, an empty one where it fails;
/// no file activates.
fn command() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let [first, second, third] =
        ["first.txt", "second.txt", "third.txt"].map(|name| scratch.path().join(name));
    for path in [&first, &second, &third] {
        written_file(path, b"text\n");
    }
    let file = |path: &Path| gio::File::for_path(path);
    let windows = own(&kept, true, false);
    windows.command(&[file(&first), file(&second)], false, None);
    until("both files open", || {
        read_file(&windows, &first).is_some() && read_file(&windows, &second).is_some()
    });
    assert_eq!(windows.list().len(), 1);
    assert_eq!(pages(&windows).len(), 2, "no new document beside them");
    windows.command(&[file(scratch.path())], false, None);
    until("the folder in the front window's pane", || {
        windows.list().iter().any(|window| {
            window
                .folder_pane()
                .folder()
                .is_some_and(|folder| folder.equal(&file(scratch.path())))
        })
    });
    assert_eq!(pages(&windows).len(), 2, "a folder opened as a document");
    windows.command(&[file(&third)], true, None);
    until("the third in a window of its own", || {
        windows.list().len() == 2 && read_file(&windows, &third).is_some()
    });
    let opened = windows.list();
    let [old, new] = opened.as_slice() else {
        panic!("{} windows", opened.len());
    };
    assert_eq!((old.pages().len(), new.pages().len()), (2, 1));
    let second_page = page_of_file(&windows, &second).unwrap_or_else(|| panic!("no page"));
    old.raise(&second_page);
    windows.open_files(&[file(&first)], false);
    until("the first raised", || {
        old.visible_page().is_some_and(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&file(&first)))
        })
    });
    assert_eq!(pages(&windows).len(), 3, "a file open already opened again");
    let piped = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"piped\n"));
    windows.command(&[], false, Some(piped.upcast()));
    until("the piped text", || {
        pages(&windows)
            .iter()
            .any(|page| text_of(&page.document()) == "piped" && !page.document().busy())
    });
    assert!(
        pages(&windows)
            .iter()
            .any(|page| text_of(&page.document()) == "piped" && page.document().is_modified())
    );
    let closed = file(&first)
        .read(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    closed
        .close(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    windows.command(&[], false, Some(closed.upcast()));
    until("the failed read", || {
        pages(&windows).len() == 5 && pages(&windows).iter().all(|page| !page.document().busy())
    });
    assert_eq!(
        pages(&windows)
            .iter()
            .filter(|page| page.document().is_draft() && page.document().char_count() == 0)
            .count(),
        1,
        "the failed read is an empty document"
    );
    windows.command(&[], false, None);
    settled();
    assert_eq!(windows.list().len(), 2, "an activation opened a window");
    // The desktop entry's New Window: `--new-window` without files.
    windows.command(&[], true, None);
    until("a new window", || windows.list().len() == 3);
    let fresh = newest(&windows).pages();
    assert_eq!(fresh.len(), 1);
    assert!(
        fresh
            .iter()
            .all(|page| page.document().is_draft() && page.document().char_count() == 0),
        "the new window has no new document"
    );
    session_ended(&windows);
}

/// Writes the session file [`opened`] reads under `kept`: `first` in the
/// history with its cursor and language, and a draft listed for `second`.
fn write_remembered(kept: &Path, first: &Path, second: &Path) {
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.history.visit(&uri(first), 100);
    state
        .history
        .remember_cursor(&uri(first), position_at(1, 1));
    state
        .history
        .remember_language(&uri(first), Some(Language::Plain));
    state
        .drafts
        .stash(Draft {
            id: draft(FILE_DRAFT),
            title: None,
            uri: Some(uri(second)),
            stashed: 50,
            remnant: false,
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(kept, &state);
}

/// A file of the history opens with its cursor and language, replacing the
/// empty new document; one with a listed draft opens from it; one asked in
/// an encoding is read in it; a draft of a file is listed with its file;
/// a file whose address the session cannot hold is not remembered.
fn opened_from_command_line() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let first = scratch.path().join("first.txt");
    let second = scratch.path().join("second.txt");
    let latin = scratch.path().join("latin.txt");
    written_file(&first, b"alpha\nbeta\n");
    written_file(&second, b"bee\n");
    written_file(&latin, b"caf\xe9\n");
    written_file(
        &kept.join(model::DRAFTS_DIRECTORY).join(FILE_DRAFT),
        b"draft of b\n",
    );
    write_remembered(&kept, &first, &second);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&first), None);
    until("the first open", || read_file(&windows, &first).is_some());
    assert_eq!(
        window.pages().len(),
        1,
        "the empty new document was replaced"
    );
    let document = read_file(&windows, &first).unwrap_or_else(|| panic!("no first"));
    assert_eq!(mark_at(&document, &document.get_insert()), (1, 1));
    assert_eq!(document.language_choice(), Some(Language::Plain));
    windows.open(&window, &gio::File::for_path(&second), None);
    until("the second from its draft", || {
        read_file(&windows, &second).is_some_and(|document| text_of(&document) == "draft of b")
    });
    let drafted = read_file(&windows, &second).unwrap_or_else(|| panic!("no second"));
    assert_eq!(drafted.draft_id(), FILE_DRAFT);
    assert!(drafted.is_modified());
    windows.open(&window, &gio::File::for_path(&latin), Some("ISO-8859-1"));
    until("the Latin-1 file", || {
        read_file(&windows, &latin).is_some_and(|document| text_of(&document) == "caf\u{e9}")
    });
    // A draft of a file is listed with the file, after the delay.
    document.insert_at_cursor("x");
    let written = document.draft_id();
    until("the draft listed with its file", || {
        read_state(&kept).is_some_and(|state| {
            state
                .drafts
                .iter()
                .any(|draft| draft.id.as_str() == written && draft.uri == Some(uri(&first)))
        })
    });
    // An address the session cannot hold: a space is no character of one.
    let odd = gio::File::for_uri("x-atomos-test:no address");
    let odd_page = || {
        pages(&windows).into_iter().find(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&odd))
        })
    };
    windows.open(&window, &odd, None);
    let odd_shown = odd_page().unwrap_or_else(|| panic!("no page"));
    read_through(&odd_shown.document());
    odd_shown.document().set_modified(false);
    close(&window, &odd_shown);
    // The first's page leaves the session's windows still modified, without
    // the question, its draft listed: moved to a tab view of no window. A
    // page closed unmodified would take its draft with it, its text being
    // the file's.
    let tab_view = window.tab_view();
    let first_shown = page_of_file(&windows, &first).unwrap_or_else(|| panic!("no page"));
    let elsewhere = adw::TabView::new();
    tab_view.transfer_page(&tab_view.page(&first_shown), &elsewhere, 0);
    settled();
    until("the first listed", || {
        listed_file(&windows, &first).is_some()
    });
    let entry = listed_file(&windows, &first).unwrap_or_else(|| panic!("not listed"));
    assert_eq!(
        entry.draft_id().as_deref(),
        Some(written.as_str()),
        "listed as its draft"
    );
    assert!(
        listed_recents(&windows)
            .iter()
            .all(|recent| recent.file().is_none_or(|known| !known.equal(&odd))),
        "a file of no address the session holds is remembered"
    );
    first_shown.document().set_modified(false);
    drop(elsewhere);
    session_ended(&windows);
    fresh_settings();
}

/// A document whose file could not be read writes no draft, neither after
/// the delay nor at quit, where another document's draft is written.
fn failed_load_no_draft() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let directory = scratch.path().join("a-directory");
    let readable = scratch.path().join("readable.txt");
    std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{}", said(&error)));
    written_file(&readable, b"readable\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&directory), None);
    until("the failure", || {
        page_of_file(&windows, &directory)
            .is_some_and(|page| page.document().failure().is_some() && !page.document().busy())
    });
    windows.open(&window, &gio::File::for_path(&readable), None);
    until("the readable file", || {
        read_file(&windows, &readable).is_some()
    });
    let failed = page_of_file(&windows, &directory)
        .unwrap_or_else(|| panic!("no page"))
        .document();
    let good = read_file(&windows, &readable).unwrap_or_else(|| panic!("no page"));
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    failed.insert_at_cursor("typed");
    good.insert_at_cursor("typed");
    until("the good draft", || drafts.join(good.draft_id()).exists());
    waited(WRITE_PAUSE / 2);
    assert!(
        !drafts.join(failed.draft_id()).exists(),
        "a failed load's draft was written"
    );
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert!(
        !drafts.join(failed.draft_id()).exists(),
        "a failed load's draft was written at quit"
    );
    session_ended(&windows);
    fresh_settings();
}

/// The open popover's entries open: a draft once, raised where it is open
/// already; a file; an entry of neither opens nothing; a draft whose name
/// the session cannot hold is written and deleted, never listed.
fn recent_opened() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let recent_file = scratch.path().join("recent.txt");
    written_file(&recent_file, b"recent\n");
    written_file(&drafts.join(LISTED_DRAFT), b"remembered text\n");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.history.visit(&uri(&recent_file), 100);
    state
        .drafts
        .stash(Draft {
            id: draft(LISTED_DRAFT),
            title: Title::from_str("Remembered").ok(),
            uri: None,
            stashed: 200,
            remnant: false,
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || {
        windows.list().len() == 1 && listed_recents(&windows).len() == 2
    });
    let window = newest(&windows);
    let blank = super::page(&window);
    let entry = listed_recents(&windows)
        .into_iter()
        .find(|recent| recent.draft_id().as_deref() == Some(LISTED_DRAFT))
        .unwrap_or_else(|| panic!("the draft is not listed"));
    windows.open_recent(&window, &entry);
    until("the draft opened", || {
        of_draft(&windows, LISTED_DRAFT)
            .is_some_and(|document| text_of(&document) == "remembered text")
    });
    assert_eq!(window.pages().len(), 2);
    window.raise(&blank);
    windows.open_recent(&window, &entry);
    settled();
    assert_eq!(window.pages().len(), 2, "an open draft was opened again");
    assert_eq!(
        super::page(&window).document().draft_id(),
        LISTED_DRAFT,
        "not raised"
    );
    let file_entry = listed_file(&windows, &recent_file).unwrap_or_else(|| panic!("not listed"));
    windows.open_recent(&window, &file_entry);
    until("the file opened", || {
        read_file(&windows, &recent_file).is_some()
    });
    assert_eq!(window.pages().len(), 3);
    windows.open_recent(&window, &glib::Object::new::<Recent>());
    settled();
    assert_eq!(window.pages().len(), 3, "an entry of nothing opened");
    quick_drafts();
    let odd = Recent::draft("not-a-draft", "Odd");
    windows.open_recent(&window, &odd);
    let document = of_draft(&windows, "not-a-draft").unwrap_or_else(|| panic!("no page"));
    read_through(&document);
    document.insert_at_cursor("odd");
    until("its draft written", || drafts.join("not-a-draft").exists());
    document.set_text("");
    until("its draft deleted", || !drafts.join("not-a-draft").exists());
    assert!(
        listed_recents(&windows)
            .iter()
            .all(|recent| recent.draft_id().as_deref() != Some("not-a-draft"))
    );
    session_ended(&windows);
    fresh_settings();
}

/// A page closed while its draft waits leaves no draft; reopening skips a
/// file open again; a file forgotten while open is remembered again at
/// closing, with the language chosen; the last window closed writes the
/// session as ended, with its size for the next window, and no autosave
/// writes over it.
fn reopened_and_remembered() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let first = scratch.path().join("first.txt");
    let second = scratch.path().join("second.txt");
    written_file(&first, b"first\n");
    written_file(&second, b"second\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&first), None);
    windows.open(&window, &gio::File::for_path(&second), None);
    until("both open", || {
        read_file(&windows, &first).is_some() && read_file(&windows, &second).is_some()
    });
    let page_of = |path: &Path| page_of_file(&windows, path).unwrap_or_else(|| panic!("no page"));
    let closing = page_of(&first).document();
    closing.insert_at_cursor("x");
    closing.set_modified(false);
    close(&window, &page_of(&first));
    closing.set_modified(true);
    let staying = page_of(&second).document();
    staying.insert_at_cursor("y");
    until("the staying draft", || {
        drafts.join(staying.draft_id()).exists()
    });
    waited(WRITE_PAUSE / 2);
    assert!(
        !drafts.join(closing.draft_id()).exists(),
        "a closed page's draft was written"
    );
    closing.set_modified(false);
    staying.set_modified(false);
    close(&window, &page_of(&second));
    assert_eq!(window.pages(), Vec::<Page>::new());
    // Closed: the first, then the second. The second open again is skipped.
    windows.open(&window, &gio::File::for_path(&second), None);
    until("the second open", || read_file(&windows, &second).is_some());
    windows.reopen_closed(&window);
    until("the first reopened", || {
        read_file(&windows, &first).is_some()
    });
    assert_eq!(window.pages().len(), 2, "a file open already was reopened");
    let reopened = page_of(&first).document();
    windows.session().forget(&gio::File::for_path(&first).uri());
    reopened.choose_language(None);
    windows.session().language_chosen();
    until("the language written", || {
        read_state(&kept).is_some_and(|state| {
            state
                .windows
                .iter()
                .flat_map(|kept| &kept.pages)
                .any(|page| page.uri == Some(uri(&first)) && page.language == Some(Language::Plain))
        })
    });
    close(&window, &page_of(&first));
    until("the first remembered again", || {
        listed_file(&windows, &first).is_some()
    });
    windows.reopen_closed(&window);
    until("the first reopened", || {
        read_file(&windows, &first).is_some()
    });
    assert_eq!(
        page_of(&first).document().language_choice(),
        Some(Language::Plain)
    );
    for page in window.pages() {
        page.document().set_modified(false);
    }
    window.set_default_size(720, 540);
    windows.new_window();
    let other = newest(&windows);
    other.close();
    until("the other closed", || windows.list().len() == 1);
    window.close();
    until("the session written as ended", || {
        read_state(&kept)
            .is_some_and(|state| state.shutdown && state.default_window_size == Size::new(720, 540))
    });
    waited(WRITE_PAUSE * 5 / 2);
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert!(
        state.shutdown,
        "an autosave wrote over the session as ended"
    );
    assert!(
        state
            .history
            .get(&uri(&second))
            .is_some_and(|recent| recent.cursor.is_some()),
        "the cursor of a page of the closed window is not remembered"
    );
    windows.new_window();
    assert_eq!(newest(&windows).default_size(), (720, 540));
    session_ended(&windows);
    fresh_settings();
}

/// Quitting writes every draft and then the session as ended, once
/// however often asked; the autosave pending is cancelled and does not
/// write over it; the session's directory, open to others before, is its
/// owner's alone after.
fn quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    std::fs::create_dir(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let document = super::page(&newest(&windows)).document();
    document.insert_at_cursor("quit text");
    // An autosave of the session is pending.
    windows.session().clear_history();
    windows.quit();
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| {
            state.shutdown
                && state
                    .windows
                    .iter()
                    .flat_map(|kept| &kept.pages)
                    .any(|page| page.draft.as_str() == document.draft_id())
        })
    });
    assert_eq!(
        std::fs::read_to_string(kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id())).ok(),
        Some("quit text\n".to_owned())
    );
    waited(WRITE_PAUSE * 5 / 2);
    assert!(
        read_state(&kept).is_some_and(|state| state.shutdown),
        "an autosave wrote over the session written at quit"
    );
    let mode = std::fs::metadata(&kept)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o700,
        "the session's directory is open: {mode:o}"
    );
    session_ended(&windows);
}

/// Quitting while a draft is written waits for it, which writes the text
/// typed meanwhile, before the session is written as ended.
fn quit_waits_for_draft() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let document = super::page(&newest(&windows)).document();
    document.insert_at_cursor("first");
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    glib::spawn_future_local({
        let document = document.clone();
        async move {
            let _ = document.write_draft().await;
        }
    });
    glib::spawn_future_local({
        let document = document.clone();
        let windows = windows.clone();
        async move {
            document.insert_at_cursor(" second");
            windows.quit();
        }
    });
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert_eq!(
        std::fs::read_to_string(&draft).ok().as_deref(),
        Some("first second\n"),
        "the program quit before the draft held the text"
    );
    session_ended(&windows);
}

/// A file's draft is deleted, and no longer listed, once its text is undone
/// back to the file's: a draft left would be read in place of the file
/// (upstream deletes it, `editor-document.c:1132`).
fn undone_to_file() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("saved.txt");
    written_file(&path, b"saved\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    windows.open(&newest(&windows), &gio::File::for_path(&path), None);
    until("the file open", || read_file(&windows, &path).is_some());
    let document = read_file(&windows, &path).unwrap_or_else(|| panic!("no page"));
    let id = document.draft_id();
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(&id);
    let listed = || {
        read_state(&kept)
            .is_some_and(|state| state.drafts.iter().any(|listed| listed.id.as_str() == id))
    };
    document.insert_at_cursor("typed ");
    until("the draft written and listed", || {
        draft.exists() && listed()
    });
    document.undo();
    assert!(!document.is_modified(), "the undone text is still modified");
    assert_eq!(text_of(&document), "saved");
    until("the draft deleted and unlisted", || {
        !draft.exists() && read_state(&kept).is_some() && !listed()
    });
    session_ended(&windows);
    fresh_settings();
}

/// A session of its own under `kept` with `path` open, its text typed in,
/// its draft written and listed, and then undone back to the file's: the
/// windows, the document, its draft's file, and whether a session file
/// lists the draft. The auto-save delay is the shortest; its timer for the
/// undo is pending.
fn undone_and_drafted(kept: &Path, path: &Path) -> (Windows, Document, PathBuf) {
    quick_drafts();
    written_file(path, b"saved\n");
    let windows = own(kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    windows.open(&newest(&windows), &gio::File::for_path(path), None);
    until("the file open", || read_file(&windows, path).is_some());
    let document = read_file(&windows, path).unwrap_or_else(|| panic!("no page"));
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    // Told once the write has ended: an undo while it runs would have it
    // write once more, which deletes the draft itself.
    let told = Rc::new(Cell::new(false));
    let handler = document.connect_local("draft-written", false, {
        let told = told.clone();
        move |_| {
            told.set(true);
            None
        }
    });
    document.insert_at_cursor("typed ");
    until("the draft written and listed", || {
        told.get() && draft.exists() && lists_draft(read_state(kept).as_ref(), &document)
    });
    document.disconnect(handler);
    document.undo();
    assert!(!document.is_modified(), "the undone text is still modified");
    (windows, document, draft)
}

/// Whether `state` lists `document`'s draft.
fn lists_draft(state: Option<&State>, document: &Document) -> bool {
    let id = document.draft_id();
    state.is_some_and(|state| state.drafts.iter().any(|listed| listed.id.as_str() == id))
}

/// A file's draft undone back to the file's, its page closed within the
/// auto-save delay, is deleted and no longer listed: closed unasked, its
/// text the file's, it would otherwise come back as changes restored.
fn undone_then_closed() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("undone.txt");
    let (windows, document, draft) = undone_and_drafted(&kept, &path);
    let window = newest(&windows);
    close(
        &window,
        &page_of_file(&windows, &path).unwrap_or_else(|| panic!("no page")),
    );
    until("the draft deleted and unlisted", || {
        !draft.exists()
            && read_state(&kept).is_some()
            && !lists_draft(read_state(&kept).as_ref(), &document)
    });
    windows.open(&window, &gio::File::for_path(&path), None);
    until("the file open again", || {
        read_file(&windows, &path).is_some()
    });
    let reopened = read_file(&windows, &path).unwrap_or_else(|| panic!("no page"));
    assert!(
        !reopened.is_modified() && !reopened.was_restored(),
        "the file opens again as changes restored"
    );
    session_ended(&windows);
    fresh_settings();
}

/// A file's draft undone back to the file's as the program quits, within
/// the auto-save delay, is deleted, and the session written as ended does
/// not list it.
fn undone_then_quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("undone.txt");
    let (windows, document, draft) = undone_and_drafted(&kept, &path);
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert!(
        !lists_draft(read_state(&kept).as_ref(), &document),
        "the session written at quit lists the undone draft"
    );
    until("the draft deleted", || !draft.exists());
    session_ended(&windows);
    fresh_settings();
}

/// A file's draft undone back to the file's as its window closes, within
/// the auto-save delay, is deleted, and the session written as ended keeps
/// the page without listing the draft.
fn undone_then_window_closed() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("undone.txt");
    let (windows, document, draft) = undone_and_drafted(&kept, &path);
    newest(&windows).close();
    until("the session written as ended", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert!(
        !lists_draft(Some(&state), &document),
        "the session written as the window closed lists the undone draft"
    );
    assert!(
        state
            .windows
            .iter()
            .flat_map(|kept| &kept.pages)
            .any(|page| page.uri == Some(uri(&path))),
        "the closed window's page is not kept"
    );
    until("the draft deleted", || !draft.exists());
    session_ended(&windows);
    fresh_settings();
}

/// The last window closed by its close button is written as ended with its
/// pages, which the next start restores, the one shown shown again (upstream
/// takes the session before the window leaves, `editor-session.c:1035-1053`).
fn last_window_restored() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let files = ["one.txt", "two.txt", "three.txt"].map(|name| scratch.path().join(name));
    for path in &files {
        written_file(path, b"kept\n");
    }
    let windows = own(&kept, true, true);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    for path in &files {
        windows.open(&window, &gio::File::for_path(path), None);
    }
    until("the three open", || {
        files.iter().all(|path| read_file(&windows, path).is_some())
    });
    assert_eq!(window.pages().len(), 3, "the new document was not replaced");
    let shown = &files[1];
    window.raise(&page_of_file(&windows, shown).unwrap_or_else(|| panic!("no page")));
    window.close();
    until("the session written as ended", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    let mut written: Vec<Uri> = state
        .windows
        .iter()
        .flat_map(|kept| &kept.pages)
        .filter_map(|page| page.uri.clone())
        .collect();
    written.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let mut expected: Vec<Uri> = files.iter().map(|path| uri(path)).collect();
    expected.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(written, expected, "the last window's pages are not kept");
    session_ended(&windows);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the three restored", || {
        files.iter().all(|path| read_file(&windows, path).is_some())
    });
    assert_eq!(windows.list().len(), 1, "the pages are not one window's");
    assert_eq!(pages(&windows).len(), 3, "a page more or less is restored");
    assert!(
        newest(&windows).visible_page().is_some_and(|page| {
            page.document()
                .file()
                .is_some_and(|file| file.equal(&gio::File::for_path(shown)))
        }),
        "the page shown is not shown again"
    );
    session_ended(&windows);
}

/// Makes a FIFO at `path`: reading it waits until it is written.
fn made_fifo(path: &Path) {
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        path,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Writes `text` into the FIFO at `path` once a reader has opened it:
/// opened without waiting, it refuses a writer until then.
fn handed_over(path: &Path, text: &[u8]) {
    use atomos_syscall::fs::{Mode, OFlags};
    until("the FIFO handed over", || {
        atomos_syscall::fs::open(path, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty())
            .map_err(std::io::Error::from)
            .and_then(|writer| std::fs::File::from(writer).write_all(text))
            .is_ok()
    });
}

/// A draft whose auto-save delay ends while its document is being read
/// again -- as the administrator, say, through a slow address -- is not
/// written: the text half read in is no change of the person's, and would
/// stand as their draft; another document's draft, due later, is written.
fn autosave_waits_for_reading() {
    fresh_settings();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let [reread, other] = ["reread.txt", "other.txt"].map(|name| scratch.path().join(name));
    written_file(&reread, b"reread\n");
    written_file(&other, b"other\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    for path in [&reread, &other] {
        windows.open(&window, &gio::File::for_path(path), None);
    }
    until("both read", || {
        read_file(&windows, &reread).is_some() && read_file(&windows, &other).is_some()
    });
    let reading = read_file(&windows, &reread).unwrap_or_else(|| panic!("no page"));
    let written = read_file(&windows, &other).unwrap_or_else(|| panic!("no page"));
    // Typed: the auto-save delay, the preferences' default, begins.
    reading.insert_at_cursor("typed ");
    // Read again within the delay, from a stream that gives more than
    // GtkSourceView's loader reads at a time, and then waits.
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .write_all("half\n".repeat(4096).as_bytes())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    glib::spawn_future_local({
        let reading = reading.clone();
        async move {
            let stream = gio::ReadInputStream::new(reader).upcast::<gio::InputStream>();
            let _ = reading.load_stream(&stream).await;
        }
    });
    until("the half read in", || {
        reading.loading() && reading.is_modified() && text_of(&reading).starts_with("half")
    });
    written.insert_at_cursor("typed ");
    until("the other draft", || {
        drafts.join(written.draft_id()).exists()
    });
    waited(WRITE_PAUSE / 2);
    assert!(reading.loading(), "the read ended before its input did");
    assert!(
        !drafts.join(reading.draft_id()).exists(),
        "the text half read was written as the draft"
    );
    drop(writer);
    until("the read ended", || !reading.busy());
    session_ended(&windows);
    fresh_settings();
}

/// Standard input left open shows its window at once, and holds neither
/// it nor the application while it is read: the window closed meanwhile
/// goes, its page with it, and none opens again once the input ends.
fn standard_input_left_open() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    windows.command(&[], true, Some(gio::ReadInputStream::new(reader).upcast()));
    until("the window shown with its page being read", || {
        windows.list().iter().any(|window| {
            window.is_visible() && window.pages().iter().any(|page| page.document().busy())
        })
    });
    let window = newest(&windows);
    let page = super::page(&window);
    let document = page.document();
    let (window_gone, page_gone) = (window.downgrade(), page.downgrade());
    drop(page);
    window.close();
    drop(window);
    until("the window freed", || window_gone.upgrade().is_none());
    until("the page freed", || page_gone.upgrade().is_none());
    assert!(document.busy(), "the read ended before its input did");
    writer
        .write_all(b"late\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    drop(writer);
    until("the read ended", || !document.busy());
    assert_eq!(text_of(&document), "late");
    assert_eq!(
        windows.list(),
        Vec::<Window>::new(),
        "a window opened again"
    );
    document.set_modified(false);
    session_ended(&windows);
}

/// A file opened in an encoding the person chose is read as any file is:
/// its language guessed, or the one remembered for it; a large one in the
/// large-file mode, its guessed language set aside until the mode is
/// left.
fn opened_in_encoding() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let big = scratch.path().join("big.rs");
    let remembered = scratch.path().join("remembered.rs");
    let mut bytes = Vec::new();
    while u64::try_from(bytes.len()).unwrap_or(u64::MAX) < atomos_text_editor::document::LARGE {
        bytes.extend_from_slice(b"fn main() { let x = \"caf\xe9\"; }\n");
    }
    written_file(&big, &bytes);
    written_file(&remembered, b"fn main() {}\n// caf\xe9\n");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.history.visit(&uri(&remembered), 100);
    state
        .history
        .remember_language(&uri(&remembered), Some(Language::Plain));
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    for path in [&big, &remembered] {
        windows.open(&window, &gio::File::for_path(path), Some("ISO-8859-1"));
    }
    until("both read", || {
        read_file(&windows, &big).is_some() && read_file(&windows, &remembered).is_some()
    });
    let large = read_file(&windows, &big).unwrap_or_else(|| panic!("no page"));
    assert_eq!(large.charset(), "ISO-8859-1");
    assert!(text_of(&large).starts_with("fn main() { let x = \"caf\u{e9}\"; }"));
    assert_eq!(
        large.large_file_mode(),
        Some(atomos_text_editor::document::LargeFileMode::Large)
    );
    assert!(!large.is_highlight_syntax(), "a large file is highlighted");
    assert!(!large.is_highlight_matching_brackets());
    large.leave_large_file_mode();
    assert!(
        large
            .language()
            .is_some_and(|language| language.id() == "rust"),
        "the language was not guessed"
    );
    let plain = read_file(&windows, &remembered).unwrap_or_else(|| panic!("no page"));
    assert_eq!(text_of(&plain), "fn main() {}\n// caf\u{e9}");
    assert_eq!(plain.language_choice(), Some(Language::Plain));
    assert!(plain.language().is_none());
    session_ended(&windows);
}

/// A draft the session's full list cannot take keeps its page: the journal
/// says it as a warning once it is written, quitting says so, translated,
/// and the program stays. A session file refused beside more drafts than a
/// list takes offers the most it takes, deletes none, and the journal says
/// the file refused and the one draft not listed, as warnings.
fn full_draft_list() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    for _ in 0..model::MOST_DRAFTS {
        state
            .drafts
            .stash(Draft {
                id: draft(&glib::uuid_string_random()),
                title: None,
                uri: None,
                stashed: 100,
                remnant: false,
            })
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let document = super::page(&window).document();
    document.insert_at_cursor("unlisted");
    let written = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    until("the draft written", || written.exists());
    let unlisted = journal::awaited(Sought::Failure("listing a draft"));
    assert_eq!(unlisted.priority(), Priority::Warning);
    windows.quit();
    let (dialog, heading, body) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    assert_eq!(
        body,
        messages::filled(
            messages::DRAFT_UNKEPT,
            &["unlisted", &messages::translated(messages::DRAFTS_FULL)]
        )
    );
    dialog.close();
    settled();
    assert_eq!(windows.list().len(), 1, "the page closed unlisted");
    assert!(written.exists());
    session_ended(&windows);
    let refused = scratch.path().join("refused");
    let drafts = refused.join(model::DRAFTS_DIRECTORY);
    for _ in 0..=model::MOST_DRAFTS {
        written_file(&drafts.join(glib::uuid_string_random().as_str()), b"x\n");
    }
    broken(&refused.join(model::FILE_NAME));
    let windows = own(&refused, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    assert_eq!(listed_recents(&windows).len(), model::MOST_DRAFTS);
    let unread = journal::awaited(Sought::Failure("reading the session"));
    assert_eq!(unread.priority(), Priority::Warning);
    let unoffered = journal::awaited(Sought::Failure(
        "offering the drafts of a refused session, 1 not listed",
    ));
    assert_eq!(unoffered.priority(), Priority::Warning);
    assert_eq!(
        std::fs::read_dir(&drafts)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .count(),
        model::MOST_DRAFTS + 1,
        "a draft past the list was deleted"
    );
    session_ended(&windows);
    fresh_settings();
}

/// A draft the full list could not take is listed once the list has room
/// and the draft is written again: quitting then keeps it and ends, with
/// nothing to say.
fn listed_once_room() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    let ids: Vec<String> = (0..model::MOST_DRAFTS)
        .map(|_| glib::uuid_string_random().to_string())
        .collect();
    for id in &ids {
        state
            .drafts
            .stash(Draft {
                id: draft(id),
                title: None,
                uri: None,
                stashed: 100,
                remnant: false,
            })
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = super::page(&window).document();
    document.insert_at_cursor("unlisted");
    let written = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    until("the draft written", || written.exists());
    assert!(!lists_draft(read_state(&kept).as_ref(), &document));
    windows.session().forget(&ids[0]);
    document.insert_at_cursor(" now");
    until("the draft listed", || {
        lists_draft(read_state(&kept).as_ref(), &document)
    });
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept)
            .is_some_and(|state| state.shutdown && lists_draft(Some(&state), &document))
    });
    waited(WRITE_PAUSE / 2);
    assert!(
        window.visible_dialog().is_none(),
        "the quit said a draft listed was not kept"
    );
    session_ended(&windows);
    fresh_settings();
}

/// What `future` comes to, run on the main loop until it ends.
fn run_to_end<T: 'static>(what: &str, future: impl Future<Output = T> + 'static) -> T {
    let slot: Rc<std::cell::RefCell<Option<T>>> = Rc::default();
    let given = slot.clone();
    glib::spawn_future_local(async move {
        let value = future.await;
        given.replace(Some(value));
    });
    until(what, || slot.borrow().is_some());
    slot.take().unwrap_or_else(|| panic!("{what} gave nothing"))
}

/// Quitting while a restored draft's document is being read again, half
/// of it in, keeps the draft on disk whole -- the text half read in is not
/// written over it -- and the page in the session written as ended.
fn half_read_at_quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(PAGE_DRAFT);
    let whole = b"the person's whole text\n".to_vec();
    written_file(&draft, &whole);
    let state = State {
        windows: vec![kept_window(
            None,
            true,
            vec![kept_page(None, PAGE_DRAFT, position_at(0, 0), true)],
        )],
        ..State::default()
    };
    write_state(&kept, &state);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the draft restored", || {
        of_draft(&windows, PAGE_DRAFT).is_some_and(|document| {
            !document.busy() && text_of(&document) == "the person's whole text"
        })
    });
    let document = of_draft(&windows, PAGE_DRAFT).unwrap_or_else(|| panic!("no page"));
    let writer = half_read(&document);
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert!(
        std::fs::read(&draft).ok() == Some(whole),
        "the draft was written over with the text half read"
    );
    assert!(
        read_state(&kept).is_some_and(|state| state
            .windows
            .iter()
            .flat_map(|kept| &kept.pages)
            .any(|page| page.draft.as_str() == PAGE_DRAFT)),
        "the page being read was left out"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    session_ended(&windows);
}

/// A document's draft is neither written over nor deleted while the
/// document is being read, nor once it was read in part: the draft on disk
/// keeps the person's text.
fn draft_kept_while_reading() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let whole = b"the person's whole text\n".to_vec();
    written_file(&drafts.join(PAGE_DRAFT), &whole);
    let reading = Document::restored(&drafts, PAGE_DRAFT, None);
    let restoring = reading.clone();
    run_to_end("the draft read", async move { restoring.load(None).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let writer = half_read(&reading);
    let writing = reading.clone();
    run_to_end("the write while reading", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        std::fs::read(drafts.join(PAGE_DRAFT)).ok() == Some(whole),
        "the draft was written over while its document was read"
    );
    drop(writer);
    until("the read ended", || !reading.busy());
    // Read in part: its file a folder, and no draft of its own read.
    let partial = read_in_part(&drafts, &scratch.path().join("a-folder"));
    written_file(&drafts.join(OTHER_DRAFT), b"the person's text\n");
    // Unmodified and empty, a file's document would have its draft
    // deleted: not while it was read in part.
    let discarded = Rc::new(Cell::new(0));
    let counted = discarded.clone();
    let handler = partial.connect_local("draft-discarded", false, move |_| {
        counted.set(counted.get() + 1);
        None
    });
    let writing = partial.clone();
    run_to_end(
        "the write of an unmodified document read in part",
        async move { writing.write_draft().await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    partial.disconnect(handler);
    // A discard deletes its draft on the main loop: let it run.
    settled();
    assert!(!partial.is_modified());
    assert_eq!(
        discarded.get(),
        0,
        "the draft was discarded after a read in part"
    );
    assert!(
        drafts.join(OTHER_DRAFT).exists(),
        "the draft was deleted after a read in part"
    );
    partial.insert_at_cursor("in part");
    let writing = partial.clone();
    run_to_end("the write after a read in part", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        std::fs::read(drafts.join(OTHER_DRAFT)).ok().as_deref(),
        Some(b"the person's text\n".as_slice()),
        "the draft was written over after a read in part"
    );
    partial.set_modified(false);
}

/// The document of draft `OTHER_DRAFT` in `drafts` whose file is
/// `folder`: its read fails with the text read in part, none.
fn read_in_part(drafts: &Path, folder: &Path) -> Document {
    std::fs::create_dir(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let partial = Document::restored(drafts, OTHER_DRAFT, Some(&gio::File::for_path(folder)));
    let loading = partial.clone();
    assert!(
        run_to_end("the failing read", async move { loading.load(None).await }).is_err(),
        "a folder was read as a document"
    );
    assert!(partial.is_partial());
    partial
}

/// The document of the page of `windows` whose text is `text`, once one
/// has it.
fn page_with_text(windows: &Windows, text: &str) -> Document {
    let found = || {
        windows
            .list()
            .iter()
            .flat_map(Window::pages)
            .map(|page| page.document())
            .find(|document| !document.busy() && text_of(document) == text)
    };
    until("the page with the text", || found().is_some());
    found().unwrap_or_else(|| panic!("no page holds {text:?}"))
}

/// Text read from standard input is held nowhere else: its draft is
/// written once the read ends, with no edit of the person's.
fn standard_input_drafted() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    let input =
        gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"from standard input\n"));
    windows.command(&[], true, Some(input.upcast()));
    let document = page_with_text(&windows, "from standard input");
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    until("the draft of standard input", || {
        std::fs::read_to_string(&draft).is_ok_and(|text| text == "from standard input\n")
    });
    session_ended(&windows);
    fresh_settings();
}

/// Text a person types while their page is being read from a slow
/// standard input -- whose changes write no draft meanwhile -- is drafted
/// once the read ends, with no edit after it.
fn typed_while_reading() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let document = super::page(&newest(&windows)).document();
    let writer = half_read(&document);
    document.begin_user_action();
    document.insert_at_cursor("typed ");
    document.end_user_action();
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    assert!(!draft.exists(), "the text half read was drafted");
    drop(writer);
    until("the read ended", || !document.busy());
    until("the draft with the text typed", || {
        std::fs::read_to_string(&draft).is_ok_and(|text| text.contains("typed "))
    });
    session_ended(&windows);
    fresh_settings();
}

/// Requirement: R22.13, text a person types is kept as a draft a moment
/// after the edit -- also when typed while the page is read, where the
/// read finds nothing to put in: a draft the open popover lists that is
/// gone, a file named that is not there yet. Then the text is held nowhere
/// else. Technique: the order forced -- the edit made once the read has
/// begun and before the main context runs again, which the read's answers
/// from GIO's pool need (the window tests' flake of 2026-12-24: a wait that
/// held before the read began let the edit fall within it, 7 runs of 120
/// under load, and the text was never drafted). Oracle: the document
/// modified once its read ended, and its draft read back with the text,
/// with no edit after the read.
fn typed_into_nothing() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let missing = scratch.path().join("not-yet.txt");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let typed_within_its_read = |document: &Document| {
        until_unsettled("the read begun", || document.loading());
        document.insert_at_cursor("typed");
        assert!(document.loading(), "the edit fell after the read");
        until("the read ended", || !document.busy());
        assert!(document.is_modified(), "the text typed is not modified");
        let draft = drafts.join(document.draft_id());
        until("the draft with the text typed", || {
            std::fs::read_to_string(&draft).is_ok_and(|text| text == "typed\n")
        });
    };
    windows.open_recent(&window, &Recent::draft(NOTHING_DRAFT, "Gone"));
    typed_within_its_read(&of_draft(&windows, NOTHING_DRAFT).unwrap_or_else(|| panic!("no page")));
    windows.open(&window, &gio::File::for_path(&missing), None);
    typed_within_its_read(
        &page_of_file(&windows, &missing)
            .unwrap_or_else(|| panic!("no page"))
            .document(),
    );
    assert!(!missing.exists(), "the file was written");
    session_ended(&windows);
    fresh_settings();
}

/// What the banner over a remnant of `gone.txt` says.
const REMNANT_SAID: &str = "\u{201c}gone.txt\u{201d} could be read only in part and is gone: this is the part that was read";

/// Requirement: R22.13 beside #862, the part a read in part took in of a
/// file that is gone when the person presses Retry is the only remnant of
/// it: kept, modified and drafted, its draft listed as a remnant's, not
/// saved by itself, and the person told that the file could be read only
/// in part and is gone -- in a banner over the text and in the question at
/// closing -- until it is saved. Technique: fault injection -- a folder in the file's place fails
/// the read, the part read put in as the loader leaves it, the folder then
/// removed -- and state-based testing through the page's own Retry, its
/// closing and its Save. Oracle: the document modified and no longer read
/// in part; its draft, the session file's entry of it, the banner's title
/// and the question's row read back; after the save, the file's bytes and
/// no banner.
fn remnant_kept() {
    quick_drafts();
    gio::Settings::new(SCHEMA)
        .set_boolean(keys::AUTOSAVE, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let path = scratch.path().join("gone.txt");
    std::fs::create_dir(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&path), None);
    let page = page_of_file(&windows, &path).unwrap_or_else(|| panic!("no page"));
    let document = page.document();
    read_through(&document);
    assert!(document.is_partial(), "a folder was read as a document");
    document.set_text("the part read");
    std::fs::remove_dir(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    activate(&page, "page.retry");
    until("the read again", || {
        !document.is_partial() && !document.busy()
    });
    assert!(document.remnant(), "the part read is no remnant");
    assert!(document.is_modified(), "the part read is not modified");
    let file = drafts.join(document.draft_id());
    until("the draft with the part read", || {
        std::fs::read_to_string(&file).is_ok_and(|text| text == "the part read\n")
    });
    let id = draft(&document.draft_id());
    until("the draft listed as a remnant's", || {
        read_state(&kept)
            .is_some_and(|state| state.drafts.get(&id).is_some_and(|listed| listed.remnant))
    });
    assert_eq!(revealed_banners(&page), [REMNANT_SAID]);
    // Saving by itself is on, and a remnant is not saved by itself: an
    // edit is drafted, and the file stays gone.
    document.insert_at_cursor("!");
    until("the draft with the edit", || {
        std::fs::read_to_string(&file).is_ok_and(|text| text.contains('!'))
    });
    waited(WRITE_PAUSE * 2);
    assert!(!path.exists(), "the remnant was saved by itself");
    close(&window, &page);
    until("the question at closing", || {
        window.visible_dialog().is_some()
    });
    let question = window
        .visible_dialog()
        .and_downcast::<adw::AlertDialog>()
        .unwrap_or_else(|| panic!("no alert"));
    let rows: Vec<String> = of_type::<adw::ActionRow>(&question)
        .iter()
        .map(|row| row.subtitle().map_or_default(|text| text.to_string()))
        .collect();
    let [row] = rows.as_slice() else {
        panic!("{} rows are listed", rows.len());
    };
    assert!(
        row.ends_with(
            "\nCould be read only in part and is gone: only the part that was read is saved"
        ),
        "{row}"
    );
    respond(&question, "_Cancel");
    until("the question answered", || {
        window.visible_dialog().is_none()
    });
    activate(&page, "page.save");
    until("the save", || !document.is_modified() && !document.busy());
    assert!(
        std::fs::read_to_string(&path).is_ok_and(|text| text.contains("the part read")),
        "the part read was not saved"
    );
    assert!(!document.remnant(), "a saved text is a remnant");
    assert_eq!(revealed_banners(&page), Vec::<String>::new());
    session_ended(&windows);
    fresh_settings();
}

/// Requirement: R22.13 beside #862, a remnant's draft read back at the
/// next start, or opened again by its file's name, is a remnant again: the
/// banner over its text says that the file could be read only in part and
/// is gone. Technique: state-based testing from a session file as a
/// remnant's page leaves it -- its draft listed as a remnant's, its file
/// gone -- restored with its page, and opened again. Oracle: the text read
/// back, the document a remnant, and the banner's title read back.
fn remnant_restored() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let gone = scratch.path().join("gone.txt");
    written_file(
        &kept.join(model::DRAFTS_DIRECTORY).join(PAGE_DRAFT),
        b"the part read\n",
    );
    let mut state = State {
        shutdown: true,
        windows: vec![kept_window(
            None,
            true,
            vec![kept_page(Some(&gone), PAGE_DRAFT, position_at(0, 0), true)],
        )],
        ..State::default()
    };
    state
        .drafts
        .stash(Draft {
            id: draft(PAGE_DRAFT),
            title: Title::from_str("gone.txt").ok(),
            uri: Some(uri(&gone)),
            stashed: 100,
            remnant: true,
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(&kept, &state);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the remnant restored", || {
        of_draft(&windows, PAGE_DRAFT)
            .is_some_and(|document| !document.busy() && text_of(&document) == "the part read")
    });
    let document = of_draft(&windows, PAGE_DRAFT).unwrap_or_else(|| panic!("no page"));
    assert!(document.remnant(), "the remnant's draft is no remnant");
    let page = page_of_file(&windows, &gone).unwrap_or_else(|| panic!("no page"));
    assert_eq!(revealed_banners(&page), [REMNANT_SAID]);
    session_ended(&windows);
    // Opened again by its file's name, the remnant's draft is read back as
    // one too.
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    windows.open(&newest(&windows), &gio::File::for_path(&gone), None);
    until("the remnant opened", || {
        of_draft(&windows, PAGE_DRAFT)
            .is_some_and(|document| !document.busy() && text_of(&document) == "the part read")
    });
    let page = page_of_file(&windows, &gone).unwrap_or_else(|| panic!("no page"));
    assert!(
        page.document().remnant(),
        "the remnant opened is no remnant"
    );
    assert_eq!(revealed_banners(&page), [REMNANT_SAID]);
    session_ended(&windows);
    fresh_settings();
}

/// A read begun as a draft is written -- by a handler of the write's
/// `save` signal, the read going on while the draft's folder is made --
/// writes no draft: the text it reads in is no draft, and its end asks for
/// the draft due then.
fn read_begun_while_drafting() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let document = Document::new(&drafts);
    document.set_text("the person's text");
    let writer: Rc<std::cell::RefCell<Option<std::io::PipeWriter>>> = Rc::default();
    let begun = writer.clone();
    let handler = document.connect_local("save", false, move |values| {
        if let Some(Ok(document)) = values.first().map(glib::Value::get::<Document>) {
            begun.replace(Some(read_begun(&document)));
        }
        None
    });
    let writing = document.clone();
    run_to_end(
        "the draft write",
        async move { writing.write_draft().await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    document.disconnect(handler);
    assert!(writer.borrow().is_some(), "no read began");
    let written = std::fs::read_to_string(drafts.join(document.draft_id())).ok();
    assert!(
        written.is_none(),
        "a draft was written though a read began: {written:?}"
    );
    drop(writer.take());
    until("the read ended", || !document.busy());
    document.set_modified(false);
}

/// A document read in part saved elsewhere writes the part read there and
/// keeps its draft, which may hold all of the text, and stays locked, so
/// that no later draft writes over that one (#862).
fn partial_saved_elsewhere() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let partial = read_in_part(&drafts, &scratch.path().join("a-folder"));
    let draft = drafts.join(OTHER_DRAFT);
    written_file(&draft, b"the person's whole text\n");
    partial.set_text("the part read");
    let elsewhere = scratch.path().join("elsewhere.txt");
    let saving = partial.clone();
    let target = gio::File::for_path(&elsewhere);
    run_to_end("the save elsewhere", async move {
        saving.save(Some(&target)).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        std::fs::read_to_string(&elsewhere).is_ok_and(|text| text.starts_with("the part read")),
        "the part read was not saved elsewhere"
    );
    assert!(!partial.is_modified());
    assert_eq!(
        std::fs::read(&draft).ok().as_deref(),
        Some(b"the person's whole text\n".as_slice()),
        "the draft was deleted by the save elsewhere"
    );
    assert!(partial.is_partial(), "the lock lifted");
}

/// One read at a time: while a page is read, a second read -- again, in
/// another encoding, as the administrator, from standard input -- or a
/// save is refused, the actions that read are not offered, and the draft
/// on disk stays whole, none written meanwhile; once the read ends, they
/// are offered again, but for Discard Changes, which a draft without a file
/// never offers.
fn second_read_refused() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let page = super::page(&newest(&windows));
    let document = page.document();
    let draft = kept.join(model::DRAFTS_DIRECTORY).join(document.draft_id());
    let whole = b"the person's whole text\n".to_vec();
    written_file(&draft, &whole);
    let restoring = document.clone();
    run_to_end("the draft read", async move { restoring.load(None).await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let reads = || {
        of_type::<gtk::Button>(&page)
            .into_iter()
            .filter(|button| {
                button
                    .action_name()
                    .and_then(|name| {
                        name.strip_prefix(&format!("{}.", atomos_text_editor::page::GROUP))
                            .map(ToOwned::to_owned)
                    })
                    .is_some_and(|name| atomos_text_editor::page::READS.contains(&name.as_str()))
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(reads().len(), atomos_text_editor::page::READS.len());
    // Each read is offered while the page is idle, Discard Changes not for
    // a draft without a file.
    let offered = || {
        reads().iter().all(|button| {
            button.is_sensitive()
                != (button.action_name().as_deref() == Some("page.discard-changes"))
        })
    };
    assert!(document.is_draft());
    assert!(offered());
    let writer = half_read(&document);
    assert!(
        reads().iter().all(|button| !button.is_sensitive()),
        "a read is offered while one runs"
    );
    let refused = |what: &str, result: Result<(), glib::Error>| {
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.matches(gio::IOErrorEnum::Busy)),
            "{what} was not refused: {result:?}"
        );
    };
    let reading = document.clone();
    refused(
        "a read again",
        run_to_end("a read again", async move {
            reading.load(None).await.map(|_| ())
        }),
    );
    let reading = document.clone();
    refused(
        "a read in another encoding",
        run_to_end("a read in another encoding", async move {
            reading.reload(Some("ISO-8859-1")).await.map(|_| ())
        }),
    );
    let reading = document.clone();
    refused(
        "a read as the administrator",
        run_to_end("a read as the administrator", async move {
            reading.load_as_administrator().await.map(|_| ())
        }),
    );
    let reading = document.clone();
    refused(
        "a read of standard input",
        run_to_end("a read of standard input", async move {
            let input = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"x\n"));
            reading.load_stream(input.upcast_ref()).await
        }),
    );
    let saving = document.clone();
    let elsewhere = gio::File::for_path(scratch.path().join("elsewhere.txt"));
    refused(
        "a save",
        run_to_end("a save", async move { saving.save(Some(&elsewhere)).await }),
    );
    assert!(document.loading(), "a refused read ended the read");
    let writing = document.clone();
    run_to_end("the write while reading", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        std::fs::read(&draft).ok() == Some(whole),
        "the draft was written over while its document was read"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    assert!(offered(), "the reads are not offered again");
    session_ended(&windows);
}

/// An empty page without a file read again -- by Retry here, as the
/// administrator alike -- from a draft not in yet is kept in the session
/// written at quit, as a restored page being read is.
fn read_again_at_quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let page = super::page(&newest(&windows));
    let document = page.document();
    assert_eq!(document.char_count(), 0);
    std::fs::create_dir_all(&drafts).unwrap_or_else(|error| panic!("{}", said(&error)));
    // A pipe: reading it waits until it is written.
    let pipe = drafts.join(document.draft_id());
    made_fifo(&pipe);
    page.activate_action("page.retry", None)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the read begun", || document.loading());
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    let id = document.draft_id();
    assert!(
        read_state(&kept).is_some_and(|state| state
            .windows
            .iter()
            .flat_map(|kept| &kept.pages)
            .any(|page| page.draft.as_str() == id)),
        "the page being read again was left out"
    );
    handed_over(&pipe, b"late text\n");
    // GtkSourceView reads no pipe as a document: the read ends, as failed.
    until("the read ended", || !document.busy());
    session_ended(&windows);
}

/// A page whose draft is still being read -- its text not in it yet -- is
/// kept in the session written at quit.
fn still_reading() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    std::fs::create_dir_all(&drafts).unwrap_or_else(|error| panic!("{}", said(&error)));
    // A pipe: reading it waits until it is written.
    let pipe = drafts.join(PAGE_DRAFT);
    made_fifo(&pipe);
    let state = State {
        windows: vec![kept_window(
            None,
            true,
            vec![kept_page(None, PAGE_DRAFT, position_at(0, 0), true)],
        )],
        ..State::default()
    };
    write_state(&kept, &state);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the page restored", || {
        of_draft(&windows, PAGE_DRAFT).is_some()
    });
    let document = of_draft(&windows, PAGE_DRAFT).unwrap_or_else(|| panic!("no page"));
    assert_eq!(document.char_count(), 0, "the draft was read");
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert!(
        state
            .windows
            .iter()
            .flat_map(|kept| &kept.pages)
            .any(|page| page.draft.as_str() == PAGE_DRAFT),
        "the page being read was left out"
    );
    handed_over(&pipe, b"late text\n");
    // GtkSourceView reads no pipe as a document: the read ends, as failed.
    until("the read ended", || !document.busy());
    session_ended(&windows);
}

/// A draft that cannot be written is said in a banner over its page until
/// it is discarded, and in the journal. Quitting a session whose directory
/// cannot be made, or whose file cannot be written, says so in an alert,
/// translated, with why, after each draft that cannot be written either,
/// and in the journal as an error; the window stays, and its closing tries
/// once more; without a window, nothing is shown, and the journal alone
/// says it.
fn unsaved_at_quit() {
    quick_drafts();
    let scratch = scratch();
    // A folder the session's directory cannot be made in.
    let shut = scratch.path().join("shut");
    std::fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let blocked = shut.join("kept");
    let windows = own(&blocked, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let page = super::page(&window);
    let document = page.document();
    document.insert_at_cursor("unsaved");
    let unkept = messages::filled(messages::DRAFT_UNKEPT, &["unsaved", ""]);
    let banner = || of_type::<adw::Banner>(&page).into_iter().next();
    until("the banner", || {
        banner().is_some_and(|banner| banner.is_revealed() && banner.title().starts_with(&unkept))
    });
    let undrafted = journal::awaited(Sought::Failure("writing a draft"));
    assert_eq!(undrafted.priority(), Priority::Warning);
    windows.quit();
    let (dialog, heading, body) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    unwritten_at_quit();
    let (drafted, directory) = body
        .split_once("\n\n")
        .unwrap_or_else(|| panic!("the draft and the session are not both said: {body}"));
    assert!(drafted.starts_with(&unkept), "{body}");
    assert!(directory.contains("(os error"), "{body}");
    dialog.close();
    settled();
    assert_eq!(windows.list().len(), 1, "the program ended unsaved");
    document.set_modified(false);
    document.discard_draft();
    until("the banner hidden", || {
        banner().is_some_and(|banner| !banner.is_revealed())
    });
    assert!(!blocked.exists(), "the session's directory was made");
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    session_ended(&windows);
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    written_file(&kept.join(model::FILE_NAME).join("inside"), b"x");
    windows.quit();
    let (dialog, heading, body) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    unwritten_at_quit();
    // The system's own words for the replacement the session tried.
    let refusal = atomos_syscall_process::replacement::replace(
        &kept.join(model::FILE_NAME),
        atomos_syscall_process::replacement::Attributes::mode(0o600),
        atomos_syscall_process::replacement::Existing::Replaced,
        |_| Ok(()),
    )
    .map_or_else(|error| said(&error), |()| String::new());
    assert_eq!(
        body, refusal,
        "the session's failure is not said by its cause"
    );
    dialog.close();
    settled();
    assert_eq!(windows.list().len(), 1, "the program ended unsaved");
    window.close();
    until("the window closed", || windows.list().is_empty());
    waited(WRITE_PAUSE * 3 / 10);
    assert!(kept.join(model::FILE_NAME).join("inside").exists());
    // Without a window, a quit that cannot write says it to the journal
    // alone, and opens none.
    windows.quit();
    unwritten_at_quit();
    waited(WRITE_PAUSE * 3 / 10);
    assert!(registered().windows().is_empty(), "a quit opened a window");
    assert!(kept.join(model::FILE_NAME).join("inside").exists());
    session_ended(&windows);
    fresh_settings();
}

/// Forgetting a draft deletes it; a key of nothing forgets nothing;
/// clearing the history leaves nothing to clear.
fn history_forgotten() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    written_file(&drafts.join(LISTED_DRAFT), b"forgotten\n");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state
        .history
        .visit(&uri(&scratch.path().join("x.txt")), 100);
    state
        .history
        .visit(&uri(&scratch.path().join("y.txt")), 200);
    state
        .drafts
        .stash(Draft {
            id: draft(LISTED_DRAFT),
            title: Title::from_str("Forgotten").ok(),
            uri: None,
            stashed: 300,
            remnant: false,
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || {
        windows.list().len() == 1 && listed_recents(&windows).len() == 3
    });
    assert!(windows.session().can_clear_history());
    windows.session().forget(LISTED_DRAFT);
    until("the draft forgotten", || {
        !drafts.join(LISTED_DRAFT).exists() && listed_recents(&windows).len() == 2
    });
    windows.session().forget("nothing");
    assert_eq!(
        listed_recents(&windows).len(),
        2,
        "a key of nothing forgot something"
    );
    windows.session().clear_history();
    assert_eq!(listed_recents(&windows), Vec::<Recent>::new());
    assert!(!windows.session().can_clear_history());
    session_ended(&windows);
}

/// The language dialog offers first the languages used most, of the open
/// documents and of the history.
fn frequent_languages_first() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let language = |id: &str| {
        Some(Language::Id(
            LanguageId::from_str(id).unwrap_or_else(|error| panic!("{}", said(&error))),
        ))
    };
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    for (name, chosen, visited) in [
        ("h.c", language("c"), 100),
        ("h.rs", language("rust"), 200),
        ("h.txt", Some(Language::Plain), 300),
    ] {
        let address = uri(&scratch.path().join(name));
        state.history.visit(&address, visited);
        state.history.remember_language(&address, chosen);
    }
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let c = sourceview5::LanguageManager::default()
        .language("c")
        .unwrap_or_else(|| panic!("GtkSourceView knows no C"));
    let document = super::page(&newest(&windows)).document();
    document.choose_language(Some(&c));
    assert_eq!(windows.session().frequent_languages(), ["c", "rust"]);
    session_ended(&windows);
}

/// Where the desktop's privacy setting says not to remember recent files,
/// the session file is written without its history, which the open popover
/// still lists for the run.
fn privacy() {
    gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup("org.gnome.desktop.privacy", true))
        .unwrap_or_else(|| panic!("the desktop's privacy schema is not installed"));
    let desktop = gio::Settings::new("org.gnome.desktop.privacy");
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let file = scratch.path().join("private.txt");
    written_file(&file, b"private\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&file), None);
    until("the history written", || {
        read_state(&kept).is_some_and(|state| state.history.get(&uri(&file)).is_some())
    });
    desktop
        .set_boolean("remember-recent-files", false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    close(
        &window,
        &page_of_file(&windows, &file).unwrap_or_else(|| panic!("no page")),
    );
    until("the history left out", || {
        read_state(&kept).is_some_and(|state| state.history.is_empty())
    });
    assert!(
        listed_file(&windows, &file).is_some(),
        "the run forgot its history"
    );
    desktop.reset("remember-recent-files");
    session_ended(&windows);
}

/// Without restore-pages, a session that ended as it should opens a new
/// document alone, keeping its pages' drafts; one that did not is restored.
fn restore_off() {
    for shutdown in [true, false] {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        let file = scratch.path().join("page.txt");
        written_file(&file, b"page\n");
        written_file(
            &kept.join(model::DRAFTS_DIRECTORY).join(PAGE_DRAFT),
            b"page draft\n",
        );
        let state = State {
            windows: vec![kept_window(
                None,
                true,
                vec![kept_page(None, PAGE_DRAFT, position_at(0, 0), true)],
            )],
            shutdown,
            ..State::default()
        };
        write_state(&kept, &state);
        let windows = own(&kept, true, false);
        windows.activate();
        until("the session started", || {
            let shown = pages(&windows);
            windows.list().len() == 1
                && !shown.is_empty()
                && shown.iter().all(|page| !page.document().busy())
        });
        let restored = of_draft(&windows, PAGE_DRAFT).is_some();
        assert_eq!(restored, !shutdown, "restored after shutdown {shutdown}");
        assert!(kept.join(model::DRAFTS_DIRECTORY).join(PAGE_DRAFT).exists());
        session_ended(&windows);
    }
}

/// Every pending write of a session, and every document of it, after the
/// one or the other is gone, does nothing: a draft of a document gone is
/// not written; a session gone writes neither a draft nor its file, and a
/// document it left changes, writes and deletes its draft, and is read, on
/// its own.
fn outlived_session() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = kept.join(model::DRAFTS_DIRECTORY);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let gone = super::page(&window).document();
    gone.insert_at_cursor("gone");
    let gone_draft = gone.draft_id();
    let weak_document = gone.downgrade();
    drop(gone);
    // Shown no more: the window lets go of it.
    windows.new_draft(&window);
    window.destroy();
    drop(window);
    until("the document gone", || weak_document.upgrade().is_none());
    waited(WRITE_PAUSE * 5 / 2);
    assert!(
        !drafts.join(&gone_draft).exists(),
        "a draft of a document gone was written"
    );
    windows.new_window();
    let window = newest(&windows);
    let left = super::page(&window).document();
    left.insert_at_cursor("left");
    windows.session().clear_history();
    std::fs::remove_file(kept.join(model::FILE_NAME))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let weak_session = windows.session().downgrade();
    window.destroy();
    drop(window);
    drop(windows);
    until("the session gone", || weak_session.upgrade().is_none());
    waited(WRITE_PAUSE * 5 / 2);
    assert!(
        !kept.join(model::FILE_NAME).exists(),
        "a session gone wrote its file"
    );
    assert!(
        !drafts.join(left.draft_id()).exists(),
        "a session gone wrote a draft"
    );
    left.insert_at_cursor(" more");
    let done = Rc::new(Cell::new(false));
    let flag = done.clone();
    let writing = left.clone();
    glib::spawn_future_local(async move {
        writing
            .write_draft()
            .await
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        flag.set(true);
    });
    until("the draft written", || done.get());
    assert_eq!(
        std::fs::read_to_string(drafts.join(left.draft_id())).ok(),
        Some("left more\n".to_owned())
    );
    left.discard_draft();
    until("the draft deleted", || {
        !drafts.join(left.draft_id()).exists()
    });
    // Read on its own, its read's end asks no session for a draft.
    let reading = left.clone();
    run_to_end("the read without a session", async move {
        let input = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"read\n"));
        reading.load_stream(input.upcast_ref()).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(text_of(&left), "read");
    left.set_modified(false);
    fresh_settings();
}

/// A window of the session file with a folder and no page opens with the
/// folder in its pane and a new document, another folder opened is written
/// at once, so that a crash keeps it, and quitting writes the folder back
/// (requirement: "the folder is part of the window's session and restored
/// with it", M12.22; technique: round trip; oracle: the session file read
/// back).
fn folder_kept() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let project = scratch.path().join("project");
    let other = scratch.path().join("other");
    for folder in [&project, &other] {
        std::fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let mut window = kept_window(None, true, Vec::new());
    window.folder = Some(uri(&project));
    write_state(
        &kept,
        &State {
            windows: vec![window],
            ..State::default()
        },
    );
    let windows = own(&kept, true, true);
    windows.activate();
    until("the window restored with its folder", || {
        windows.list().iter().any(|window| {
            window
                .folder_pane()
                .folder()
                .is_some_and(|folder| folder.equal(&gio::File::for_path(&project)))
        })
    });
    for window in windows.list() {
        window.open_folder(&gio::File::for_path(&other));
    }
    until("the folder opened written at once", || {
        read_state(&kept).is_some_and(|state| {
            !state.shutdown
                && state
                    .windows
                    .iter()
                    .any(|window| window.folder.as_ref() == Some(&uri(&other)))
        })
    });
    for window in windows.list() {
        window.open_folder(&gio::File::for_path(&project));
    }
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| {
            state.shutdown
                && state
                    .windows
                    .iter()
                    .any(|window| window.folder.as_ref() == Some(&uri(&project)))
        })
    });
    session_ended(&windows);
}
