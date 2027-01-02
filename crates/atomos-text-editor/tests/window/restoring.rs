// SPDX-License-Identifier: GPL-3.0-or-later

//! The session restored and written: a start restores the windows and pages
//! a session file names, deletes the drafts no one needs, and sets a file it
//! cannot read aside with every draft kept; files open from the command
//! line, from the open popover and again after closing, taking their draft,
//! cursor, language and encoding; drafts wait for the auto-save delay and
//! never follow a failed load; quitting writes every draft and the session
//! last, and says when it cannot; the history is cleared and forgotten, and
//! kept whatever GNOME's privacy key says.
//!
//! Each test keeps a session of its own under a scratch directory, joined to
//! the application, so that the process's own session is left as it was.

#[path = "restoring/closing.rs"]
mod closing;
#[path = "restoring/opening.rs"]
mod opening;
#[path = "restoring/session_file.rs"]
pub(super) mod session_file;
#[path = "restoring/shown.rs"]
pub(super) mod shown;
#[path = "restoring/unread.rs"]
pub(super) mod unread;

use std::cell::Cell;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr as _;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_desktop_testkit::wait::{completed, ran_for, until_undrained, waited};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::{
    TEXT_EDITOR_DRAFT_NOT_LISTED, TEXT_EDITOR_DRAFT_NOT_WRITTEN, TEXT_EDITOR_SESSION_NOT_READ,
};
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::application::Windows;
use atomos_text_editor::document::Document;
use atomos_text_editor::messages;
use atomos_text_editor::page::Page;
use atomos_text_editor::recent::Recent;
use atomos_text_editor::session::{REFUSED_FILE_NAME, WRITE_PAUSE};
use atomos_text_editor::settings::{SCHEMA, keys};
use atomos_text_editor::window::Window;
use atomos_text_editor_model::session::{
    self as model, Draft, Encoding, Language, LanguageId, Stamp, State, Title, Uri,
};
use sourceview5::prelude::*;

use self::session_file::{
    BROKEN, FILE_DRAFT, FIRST_DRAFT, LISTED_DRAFT, MISSING_DRAFT, NOTHING_DRAFT, ORPHAN_DRAFT,
    OTHER_DRAFT, PAGE_DRAFT, SECOND_DRAFT, UNUSED_DRAFT, broken, draft, kept_page, kept_window,
    listed, looping_session, offered_at_its_last_change, position_at, read_state, stash, too_large,
    unreadable_session, uri, write_state, written_file,
};
use self::shown::{
    listed_file, listed_recents, mark_at, newest, of_draft, page_of_file, pages, pages_said,
    read_file,
};
use super::{
    DraftAt, activate, draft_at, draft_held, draft_string, draft_text, drafts_of, drained,
    fresh_settings, half_read, of_type, read_begun, registered, respond, revealed_banners, said,
    scratch, seeded, store_held, text_of, until,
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
        Test::new("the_history_is_written_whatever_gnome_says", history_kept),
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
    .chain(closing::failing_tests())
    .chain(opening::opening_tests())
    .collect()
}

/// The tests of drafts and pages while their documents are read.
fn reading_tests() -> Vec<Test> {
    vec![
        Test::new("a_draft_still_being_read_is_kept_at_quit", still_reading),
        Test::new("a_draft_half_read_is_kept_whole_at_quit", half_read_at_quit),
        Test::new(
            "a_draft_is_not_written_over_while_its_document_is_read_or_after_its_read_failed",
            draft_kept_while_reading,
        ),
        Test::new(
            "standard_input_is_drafted_once_read_with_no_edit",
            standard_input_drafted,
        ),
        Test::new(
            "text_typed_during_a_read_is_stopped_and_the_read_drafted_once_it_ends",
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
            "a_draft_showing_codes_read_back_shows_them_as_codes_again",
            codes_restored,
        ),
        Test::new(
            "a_read_begun_as_a_draft_is_written_is_not_drafted",
            read_begun_while_drafting,
        ),
        Test::new(
            "a_document_whose_read_failed_saved_elsewhere_keeps_its_draft_and_its_lock",
            failed_saved_elsewhere,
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
    drained();
}

/// A session of the test's own under `directory`, joined to the
/// application, kept and restoring pages as asked; no other window open.
pub(super) fn own(directory: &Path, kept: bool, restore_pages: bool) -> Windows {
    cleared();
    let session = super::session_under(&gio::Settings::new(SCHEMA.word()), directory);
    session.set_application(&registered());
    session.set_kept(kept);
    session.set_restore_pages(restore_pages);
    Windows::new(&session, &crate::fixture("file-actions"))
}

/// The session of `windows` ended: kept no longer, so that no write of its
/// outlives the test, and its windows destroyed with their documents marked
/// saved.
pub(super) fn session_ended(windows: &Windows) {
    windows.session().set_kept(false);
    for window in windows.list() {
        for page in window.pages() {
            page.document().set_modified(false);
        }
        window.destroy();
    }
    drained();
}

/// The preferences with the shortest auto-save delay, one second.
fn quick_drafts() {
    fresh_settings()
        .set_uint(keys::AUTO_SAVE_DELAY, 1)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Runs the main context through the read of `document` its page began:
/// a page's read starts as the context runs after the page is made, so
/// that a document not busy yet may not have begun it.
fn read_through(document: &Document) {
    until_undrained("the read begun", || document.loading());
    until("the read ended", || !document.busy());
}

/// Closes `page` of `window`, which holds no unsaved text.
fn close(window: &Window, page: &Page) {
    let tab_view = window.tab_view();
    tab_view.close_page(&tab_view.page(page));
    drained();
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

/// Waits for the journal's entry of a session write that failed `when`,
/// "the program quit" or "its last window closed": that write says it as
/// an error, and the session's writes while it runs as warnings, so that
/// the next error said is its own, however many of those came before or
/// after it.
#[track_caller]
fn session_unwritten(when: &str) {
    let unwritten = journal::awaited(Sought::Priority(Priority::Error));
    assert!(
        unwritten
            .text
            .starts_with(&format!("the session could not be written as {when}: ")),
        "{}",
        unwritten.text
    );
}

/// Writes the files, the drafts and the session file [`restored`] reads:
/// the files under `scratch`, the session under `kept`; the paths of the
/// two files that open.
fn restorable(scratch: &Path, kept: &Path) -> (PathBuf, PathBuf) {
    let drafts = drafts_of(kept);
    let first = scratch.join("first.txt");
    let second = scratch.join("second.txt");
    let missing = scratch.join("missing.txt");
    written_file(&first, b"one\ntwo\nthree\n");
    written_file(&second, b"second\nline\n");
    seeded(&drafts, PAGE_DRAFT, b"draft page\n");
    seeded(&drafts, LISTED_DRAFT, b"listed\n");
    seeded(&drafts, UNUSED_DRAFT, b"unused\n");
    written_file(&drafts.join("stray"), b"stray\n");
    // What a write cut short left: a file under the store's own name.
    written_file(
        &drafts
            .join(PAGE_DRAFT)
            .join(format!("{}c07", atomos_drafts::STAGING)),
        b"cut short\n",
    );
    let mut chosen = kept_page(Some(&first), FIRST_DRAFT, position_at(1, 2), true);
    chosen.selection.bound = position_at(1, 3);
    chosen.encoding =
        Some(Encoding::from_str("UTF-8").unwrap_or_else(|error| panic!("{}", said(&error))));
    chosen.language = Some(Language::Plain);
    let several = kept_window(
        false,
        vec![
            chosen,
            kept_page(Some(&missing), MISSING_DRAFT, position_at(0, 0), false),
            kept_page(None, NOTHING_DRAFT, position_at(0, 0), false),
            // Past the text: the cursor goes to its end.
            kept_page(None, PAGE_DRAFT, position_at(99, 99), false),
        ],
    );
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.windows = vec![
        // Past the end of a line that is not the last.
        kept_window(
            true,
            vec![kept_page(
                Some(&second),
                SECOND_DRAFT,
                position_at(0, 99),
                false,
            )],
        ),
        several,
        kept_window(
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
    listed(&mut state, LISTED_DRAFT, Some(title), None, 100);
    write_state(kept, &state);
    (first, second)
}

/// A session file of three windows, the one in front first: a start opens
/// it last; each page whose file is there or that has a draft opens with its
/// cursor, encoding and language, the shown one raised; a window left
/// without pages gets a new document; the drafts are kept, the listed ones
/// and the one no one names offered; a window closing leaves the session.
fn restored() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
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
    // The window of several pages, its pages in their order.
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
    // The window whose page is gone has a new document.
    let blank = emptied.pages();
    assert_eq!(blank.len(), 1);
    assert!(
        blank
            .iter()
            .all(|page| page.document().is_draft() && page.document().char_count() == 0)
    );
    // The window in front is opened last.
    let in_front = super::page(last).document();
    assert_eq!(in_front.draft_id(), SECOND_DRAFT);
    assert_eq!(
        mark_at(&in_front, &in_front.get_insert()),
        (0, 6),
        "the end of its line"
    );
    // Every draft stays, the one no one names offered; what a write cut
    // short left is gone.
    assert!(
        !drafts
            .join(PAGE_DRAFT)
            .join(format!("{}c07", atomos_drafts::STAGING))
            .exists(),
        "a write cut short stays"
    );
    assert!(
        drafts.join("stray").exists(),
        "a file of no draft's name is deleted"
    );
    for id in [UNUSED_DRAFT, LISTED_DRAFT, PAGE_DRAFT] {
        assert!(draft_held(&drafts, id), "{id} is gone");
    }
    let offered = listed_recents(&windows);
    assert_eq!(offered.len(), 2);
    assert!(offered.iter().any(|recent| {
        recent.draft_id().as_deref() == Some(LISTED_DRAFT)
            && recent.title() == "Listed"
            && recent.is_modified()
    }));
    assert!(offered_at_its_last_change(&drafts, &offered, UNUSED_DRAFT));
    // A window closing is written out of the session.
    for page in front.pages() {
        page.document().set_modified(false);
    }
    front.close();
    until("the session written without it", || {
        read_state(&kept).is_some_and(|state| state.windows.len() == 1)
    });
    session_ended(&windows);
}

/// The kind of a file and its length, to know it again.
fn fingerprint(path: &Path) -> Option<(bool, u64)> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|metadata| (metadata.is_dir(), metadata.len()))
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
        let drafts = drafts_of(&kept);
        let file = kept.join(model::FILE_NAME);
        let aside = kept.join(REFUSED_FILE_NAME);
        seeded(&drafts, ORPHAN_DRAFT, b"orphan\n");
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
        assert!(draft_held(&drafts, ORPHAN_DRAFT) && drafts.join("stray").exists());
        let offered = listed_recents(&windows);
        let [orphan] = offered.as_slice() else {
            panic!("{} entries are offered", offered.len());
        };
        assert_eq!(orphan.draft_id().as_deref(), Some(ORPHAN_DRAFT));
        assert_eq!(
            orphan.title(),
            messages::translated(messages::NEW_DOCUMENT.message())
        );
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
    seeded(&drafts_of(&kept), ORPHAN_DRAFT, b"orphan\n");
    broken(&file);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    assert_eq!(std::fs::read(&file).ok().as_deref(), Some(BROKEN));
    assert!(kept.join(REFUSED_FILE_NAME).join("inside").exists());
    assert!(draft_held(&drafts_of(&kept), ORPHAN_DRAFT));
    assert_eq!(listed_recents(&windows).len(), 1, "the draft is offered");
    ran_for(WRITE_PAUSE * 3 / 2);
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
    ran_for(WRITE_PAUSE * 3 / 10);
    windows.activate();
    drained();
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
    drained();
    assert_eq!(
        windows.list().len(),
        1,
        "the window closed though cancelled"
    );
    document.set_modified(false);
    window.close();
    until("the window closed", || windows.list().is_empty());
    ran_for(WRITE_PAUSE * 3 / 2);
    assert_eq!(
        std::fs::read(scratch.path().join(model::FILE_NAME)).ok(),
        before
    );
    assert!(!drafts_of(scratch.path()).exists());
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
    // A miss says what each page held and whether the main context had
    // work ready, so that it names its cause: alone and in twelve runs of
    // the whole target this read took at most 1.09 s, and one red of the
    // gate's is unexplained (measurement 0476).
    let piped_read = || {
        pages(&windows)
            .iter()
            .any(|page| text_of(&page.document()) == "piped" && !page.document().busy())
    };
    if let Err(missed) = waited(Timeout::Answer, piped_read) {
        panic!(
            "the piped text {}; the main context had work ready: {}; the pages: {}",
            said(&missed),
            glib::MainContext::default().pending(),
            pages_said(&windows)
        );
    }
    drained();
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
    drained();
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
            // The file as the person left it: the draft is read back over
            // it unchanged.
            stamp: super::file_stamp(second).map(|stamp| {
                Stamp::from_str(&stamp).unwrap_or_else(|error| panic!("{}", said(&error)))
            }),
            stashed: 50,
            remnant: false,
            codes: false,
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
    seeded(&drafts_of(&kept), FILE_DRAFT, b"draft of b\n");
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
    assert!(
        !drafted.externally_modified(),
        "the file as the person left it was told changed"
    );
    windows.open(&window, &gio::File::for_path(&latin), Some("ISO-8859-1"));
    until("the Latin-1 file", || {
        read_file(&windows, &latin).is_some_and(|document| text_of(&document) == "caf\u{e9}")
    });
    // A draft of a file is listed with the file and its stamp, after the
    // delay.
    document.insert_at_cursor("x");
    let written = document.draft_id();
    let stamp = document.stamp();
    assert!(stamp.is_some(), "a file read keeps no stamp");
    until("the draft listed with its file", || {
        read_state(&kept).is_some_and(|state| {
            state.drafts.iter().any(|draft| {
                draft.id.as_str() == written
                    && draft.uri == Some(uri(&first))
                    && draft.stamp.as_ref().map(Stamp::as_str) == stamp.as_deref()
            })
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
    drained();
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
    let drafts = drafts_of(&kept);
    failed.insert_at_cursor("typed");
    good.insert_at_cursor("typed");
    until("the good draft", || draft_held(&drafts, &good.draft_id()));
    ran_for(WRITE_PAUSE / 2);
    assert!(
        !draft_held(&drafts, &failed.draft_id()),
        "a failed load's draft was written"
    );
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert!(
        !draft_held(&drafts, &failed.draft_id()),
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
    let drafts = drafts_of(&kept);
    let recent_file = scratch.path().join("recent.txt");
    written_file(&recent_file, b"recent\n");
    seeded(&drafts, LISTED_DRAFT, b"remembered text\n");
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.history.visit(&uri(&recent_file), 100);
    listed(
        &mut state,
        LISTED_DRAFT,
        Title::from_str("Remembered").ok(),
        None,
        200,
    );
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
    drained();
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
    drained();
    assert_eq!(window.pages().len(), 3, "an entry of nothing opened");
    quick_drafts();
    let odd = Recent::draft("not-a-draft", "Odd");
    windows.open_recent(&window, &odd);
    let document = of_draft(&windows, "not-a-draft").unwrap_or_else(|| panic!("no page"));
    read_through(&document);
    document.insert_at_cursor("odd");
    until("its draft written", || draft_held(&drafts, "not-a-draft"));
    document.set_text("");
    until("its draft deleted", || !draft_held(&drafts, "not-a-draft"));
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
/// session as ended, and no autosave writes over it.
fn reopened_and_remembered() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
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
        draft_held(&drafts, &staying.draft_id())
    });
    ran_for(WRITE_PAUSE / 2);
    assert!(
        !draft_held(&drafts, &closing.draft_id()),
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
    windows.new_window();
    let other = newest(&windows);
    other.close();
    until("the other closed", || windows.list().len() == 1);
    window.close();
    until("the session written as ended", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    ran_for(WRITE_PAUSE * 5 / 2);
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
    session_ended(&windows);
    fresh_settings();
}

/// Quitting writes every draft and then the session as ended, once
/// however often asked; the autosave pending is cancelled and does not
/// write over it; the session's directory, which the program makes, is its
/// owner's alone.
fn quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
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
        draft_string(&drafts_of(&kept), &document.draft_id()),
        Some("quit text\n".to_owned())
    );
    ran_for(WRITE_PAUSE * 5 / 2);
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
    let draft = draft_at(&drafts_of(&kept), &document.draft_id());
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
        draft.string().as_deref(),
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
    let draft = draft_at(&drafts_of(&kept), &id);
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
fn undone_and_drafted(kept: &Path, path: &Path) -> (Windows, Document, DraftAt) {
    quick_drafts();
    written_file(path, b"saved\n");
    let windows = own(kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    windows.open(&newest(&windows), &gio::File::for_path(path), None);
    until("the file open", || read_file(&windows, path).is_some());
    let document = read_file(&windows, path).unwrap_or_else(|| panic!("no page"));
    let draft = draft_at(&drafts_of(kept), &document.draft_id());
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

/// The lock of the draft `id` of the store in `drafts` held by the test
/// alone: the store still says it holds the draft, and every read of it
/// waits until the lock is dropped (the store's `.locks/<draft>`).
fn draft_lock_held(drafts: &Path, id: &str) -> atomos_syscall_process::locked::Locked {
    let locks = drafts.join(".locks");
    std::fs::create_dir_all(&locks).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file =
        atomos_syscall_process::locked::opened(&locks.join(super::draft_name(id).word()), true)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    atomos_syscall_process::locked::Locked::exclusive(file)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// A draft whose auto-save delay ends while its document is being read
/// again -- through a slow address, say -- is not
/// written: the read's end replaces the text, and asks for the draft due
/// then; another document's draft, due later, is written.
fn autosave_waits_for_reading() {
    fresh_settings();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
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
    let writer = half_read(&reading);
    written.insert_at_cursor("typed ");
    until("the other draft", || {
        draft_held(&drafts, &written.draft_id())
    });
    ran_for(WRITE_PAUSE / 2);
    assert!(reading.loading(), "the read ended before its input did");
    assert!(
        !draft_held(&drafts, &reading.draft_id()),
        "a draft was written while the text was read"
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
    // The test holds neither the window nor a document past the session's
    // end, only weak references: GTK disposes a destroyed window at its last
    // reference, and until then its views go on laying out, and the large
    // document's context engine analysing, the ten mebibytes read -- 7 to
    // 15 s of work that the end's drain waits for, past its bound under
    // load (measurement 0476).
    let window = {
        let window = newest(&windows);
        for path in [&big, &remembered] {
            windows.open(&window, &gio::File::for_path(path), Some("ISO-8859-1"));
        }
        window.downgrade()
    };
    // The texts are read as the read ends, before the views' background
    // layout of them, which this test does not wait for: with three busy
    // threads a processor beside it, that runs past a drain's bound
    // (measurement 0476).
    until_undrained("both read", || {
        read_file(&windows, &big).is_some() && read_file(&windows, &remembered).is_some()
    });
    let documents = {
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
        [large.downgrade(), plain.downgrade()]
    };
    session_ended(&windows);
    assert!(window.upgrade().is_none(), "the window outlived its end");
    assert!(
        documents
            .iter()
            .all(|document| document.upgrade().is_none()),
        "a document outlived its window"
    );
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
        listed(&mut state, &glib::uuid_string_random(), None, None, 100);
    }
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let document = super::page(&window).document();
    document.insert_at_cursor("unlisted");
    let written = draft_at(&drafts_of(&kept), &document.draft_id());
    until("the draft written", || written.exists());
    let unlisted = journal::awaited(Sought::Message(&TEXT_EDITOR_DRAFT_NOT_LISTED));
    assert_eq!(unlisted.priority, Priority::Warning);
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
    drained();
    assert_eq!(windows.list().len(), 1, "the page closed unlisted");
    assert!(written.exists());
    session_ended(&windows);
    // The first session said its unlisted draft each time it stashed it.
    journal::passed_over();
    let refused = scratch.path().join("refused");
    let drafts = drafts_of(&refused);
    for _ in 0..=model::MOST_DRAFTS {
        seeded(&drafts, glib::uuid_string_random().as_str(), b"x\n");
    }
    broken(&refused.join(model::FILE_NAME));
    let windows = own(&refused, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    assert_eq!(listed_recents(&windows).len(), model::MOST_DRAFTS);
    let unread = journal::awaited(Sought::Message(&TEXT_EDITOR_SESSION_NOT_READ));
    assert_eq!(unread.priority, Priority::Warning);
    let unoffered = journal::awaited(Sought::Message(&TEXT_EDITOR_DRAFT_NOT_LISTED));
    assert_eq!(unoffered.priority, Priority::Warning);
    assert!(
        unoffered
            .text
            .starts_with("1 drafts no session names are not offered: "),
        "{}",
        unoffered.text
    );
    assert_eq!(
        atomos_drafts::Store::in_directory(drafts)
            .listed()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .len(),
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
        listed(&mut state, id, None, None, 100);
    }
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let document = super::page(&window).document();
    document.insert_at_cursor("unlisted");
    let written = draft_at(&drafts_of(&kept), &document.draft_id());
    until("the draft written", || written.exists());
    assert!(!lists_draft(read_state(&kept).as_ref(), &document));
    windows
        .session()
        .delete_draft(&ids[0], atomos_drafts::Confirmation::given());
    document.insert_at_cursor(" now");
    until("the draft listed", || {
        lists_draft(read_state(&kept).as_ref(), &document)
    });
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept)
            .is_some_and(|state| state.shutdown && lists_draft(Some(&state), &document))
    });
    ran_for(WRITE_PAUSE / 2);
    assert!(
        window.visible_dialog().is_none(),
        "the quit said a draft listed was not kept"
    );
    session_ended(&windows);
    fresh_settings();
}

/// Quitting while a restored draft's document is being read again, half
/// of it read, keeps the draft on disk whole -- the text being read is not
/// written over it -- and the page in the session written as ended.
fn half_read_at_quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let draft = draft_at(&drafts_of(&kept), PAGE_DRAFT);
    let whole = b"the person's whole text\n".to_vec();
    draft.write(&whole);
    let state = State {
        windows: vec![kept_window(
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
        draft.text() == Some(whole),
        "the draft was written over while the text was read"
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
/// document is being read, nor after its read failed: the draft on disk
/// keeps the person's text.
fn draft_kept_while_reading() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let whole = b"the person's whole text\n".to_vec();
    seeded(&drafts, PAGE_DRAFT, &whole);
    let reading = Document::restored(&drafts, PAGE_DRAFT, None, None);
    let restoring = reading.clone();
    completed("the draft read", async move {
        restoring
            .load(super::pages::consented(&restoring), None)
            .await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let writer = half_read(&reading);
    let writing = reading.clone();
    completed("the write while reading", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        draft_text(&drafts, PAGE_DRAFT) == Some(whole),
        "the draft was written over while its document was read"
    );
    drop(writer);
    until("the read ended", || !reading.busy());
    // Its read failed: its file a folder, and no draft of its own read.
    let failed = failed_read(&drafts, &scratch.path().join("a-folder"));
    seeded(&drafts, OTHER_DRAFT, b"the person's text\n");
    // Unmodified and empty, a file's document would have its draft
    // deleted: not after its read failed.
    let discarded = Rc::new(Cell::new(0));
    let counted = discarded.clone();
    let handler = failed.connect_local("draft-discarded", false, move |_| {
        counted.set(counted.get() + 1);
        None
    });
    let writing = failed.clone();
    completed(
        "the write of an unmodified document whose read failed",
        async move { writing.write_draft().await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    failed.disconnect(handler);
    // A discard deletes its draft on the main loop: let it run.
    drained();
    assert!(!failed.is_modified());
    assert_eq!(
        discarded.get(),
        0,
        "the draft was discarded after a failed read"
    );
    assert!(
        draft_held(&drafts, OTHER_DRAFT),
        "the draft was deleted after a failed read"
    );
    failed.insert_at_cursor("changed");
    let writing = failed.clone();
    completed("the write after a failed read", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        draft_text(&drafts, OTHER_DRAFT).as_deref(),
        Some(b"the person's text\n".as_slice()),
        "the draft was written over after a failed read"
    );
    failed.set_modified(false);
}

/// The document of draft `OTHER_DRAFT` in `drafts` whose file is
/// `folder`: its read fails, its text none.
fn failed_read(drafts: &Path, folder: &Path) -> Document {
    std::fs::create_dir(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    let failed = Document::restored(
        drafts,
        OTHER_DRAFT,
        Some(&gio::File::for_path(folder)),
        None,
    );
    let loading = failed.clone();
    assert!(
        completed("the failing read", async move {
            loading.load(super::pages::consented(&loading), None).await
        })
        .is_err(),
        "a folder was read as a document"
    );
    assert!(failed.read_failed());
    failed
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
    let draft = draft_at(&drafts_of(&kept), &document.draft_id());
    until("the draft of standard input", || {
        draft
            .string()
            .is_some_and(|text| text == "from standard input\n")
    });
    session_ended(&windows);
    fresh_settings();
}

/// Text a person types while their page is being read from a slow
/// standard input is stopped -- the read's end replaces the text, which
/// would lose it -- and the text read alone is drafted once the read ends,
/// with no edit after it.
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
    assert_eq!(
        text_of(&document),
        "",
        "a person's edit went in while the text was read"
    );
    let draft = draft_at(&drafts_of(&kept), &document.draft_id());
    assert!(
        !draft.exists(),
        "a draft was written while the text was read"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    let read = "half\n".repeat(4096);
    until("the draft of the text read", || {
        draft.string().is_some_and(|text| text == read)
    });
    assert!(!text_of(&document).contains("typed"));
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
    let drafts = drafts_of(&kept);
    let missing = scratch.path().join("not-yet.txt");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let typed_within_its_read = |document: &Document| {
        until_undrained("the read begun", || document.loading());
        document.insert_at_cursor("typed");
        assert!(document.loading(), "the edit fell after the read");
        until("the read ended", || !document.busy());
        assert!(document.is_modified(), "the text typed is not modified");
        let draft = draft_at(&drafts, &document.draft_id());
        until("the draft with the text typed", || {
            draft.string().is_some_and(|text| text == "typed\n")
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
    gio::Settings::new(SCHEMA.word())
        .set_boolean(keys::AUTOSAVE, true)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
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
    assert!(document.read_failed(), "a folder was read as a document");
    document.set_text("the part read");
    std::fs::remove_dir(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    // A read again would set the text typed aside: asked first, and
    // Cancel, the default, keeps it.
    activate(&page, "page.retry");
    let question = super::encodings::alert(&window);
    assert_eq!(question.default_response().as_deref(), Some("cancel"));
    respond(&question, "_Cancel");
    assert_eq!(text_of(&document), "the part read", "Cancel set it aside");
    activate(&page, "page.retry");
    respond(&super::encodings::alert(&window), "_Discard");
    until("the read again", || {
        !document.read_failed() && !document.busy()
    });
    assert!(document.remnant(), "the part read is no remnant");
    assert!(document.is_modified(), "the part read is not modified");
    let file = draft_at(&drafts, &document.draft_id());
    until("the draft with the part read", || {
        file.string().is_some_and(|text| text == "the part read\n")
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
        file.string().is_some_and(|text| text.contains('!'))
    });
    ran_for(WRITE_PAUSE * 2);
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
    seeded(&drafts_of(&kept), PAGE_DRAFT, b"the part read\n");
    let mut state = State {
        shutdown: true,
        windows: vec![kept_window(
            true,
            vec![kept_page(Some(&gone), PAGE_DRAFT, position_at(0, 0), true)],
        )],
        ..State::default()
    };
    stash(
        &mut state,
        Draft {
            id: draft(PAGE_DRAFT),
            title: Title::from_str("gone.txt").ok(),
            uri: Some(uri(&gone)),
            stamp: None,
            stashed: 100,
            remnant: true,
            codes: false,
        },
    );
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

/// Requirement: M22.706 and the review's finding 2: a draft whose text
/// shows bytes as their codes, read back at the next start, shows them as
/// codes again -- the bar, no save by itself, and read-only (the ruling on
/// U+0000 of 2026-12-29). Technique: state-based testing from a session file as such a
/// page leaves it, its draft listed with its codes. Oracle: the text read
/// back, the document's state, and the info bar's page.
fn codes_restored() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let file = scratch.path().join("coded.txt");
    written_file(&file, b"\xef\xbb\xbfcaf\xe9\n");
    draft_at(&drafts_of(&kept), PAGE_DRAFT).write(b"typed caf\\E9\n");
    let mut state = State {
        shutdown: true,
        windows: vec![kept_window(
            true,
            vec![kept_page(Some(&file), PAGE_DRAFT, position_at(0, 0), true)],
        )],
        ..State::default()
    };
    stash(
        &mut state,
        Draft {
            id: draft(PAGE_DRAFT),
            title: Title::from_str("coded.txt").ok(),
            uri: Some(uri(&file)),
            stamp: None,
            stashed: 100,
            remnant: false,
            codes: true,
        },
    );
    write_state(&kept, &state);
    let windows = own(&kept, true, true);
    windows.activate();
    until("the draft restored", || {
        of_draft(&windows, PAGE_DRAFT)
            .is_some_and(|document| !document.busy() && text_of(&document) == "typed caf\\E9")
    });
    let document = of_draft(&windows, PAGE_DRAFT).unwrap_or_else(|| panic!("no page"));
    assert!(document.shows_codes(), "the codes restored as text");
    assert!(!document.read_failed());
    session_ended(&windows);
    fresh_settings();
}

/// A read begun as a draft is written -- by a handler of the write's
/// `save` signal, the read going on while the store writes -- has nothing
/// of the text it reads in drafted by that write: the draft holds the text
/// as it was when the write took it, and the read's end asks for the draft
/// due then.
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
    completed(
        "the draft write",
        async move { writing.write_draft().await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    document.disconnect(handler);
    assert!(writer.borrow().is_some(), "no read began");
    let written = draft_string(&drafts, &document.draft_id());
    assert_eq!(
        written.as_deref(),
        Some("the person's text\n"),
        "the draft holds other than the text the write took"
    );
    drop(writer.take());
    until("the read ended", || !document.busy());
    document.set_modified(false);
}

/// A document whose read failed saved elsewhere writes the text it holds
/// there and keeps its draft, which may hold the person's, and stays
/// locked, so that no later draft writes over that one (#862).
fn failed_saved_elsewhere() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let failed = failed_read(&drafts, &scratch.path().join("a-folder"));
    let draft = draft_at(&drafts, OTHER_DRAFT);
    draft.write(b"the person's whole text\n");
    failed.set_text("the text held");
    let elsewhere = scratch.path().join("elsewhere.txt");
    let saving = failed.clone();
    let target = gio::File::for_path(&elsewhere);
    completed("the save elsewhere", async move {
        saving.save(Some(&target)).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        std::fs::read_to_string(&elsewhere).is_ok_and(|text| text.starts_with("the text held")),
        "the text held was not saved elsewhere"
    );
    assert!(!failed.is_modified());
    assert_eq!(
        draft.text().as_deref(),
        Some(b"the person's whole text\n".as_slice()),
        "the draft was deleted by the save elsewhere"
    );
    assert!(failed.read_failed(), "the lock lifted");
}

/// One read at a time: while a page is read, a second read -- again, or
/// from standard input -- or a save is refused, the actions that read are
/// not offered, and the draft on disk stays whole, none written meanwhile;
/// once the read ends, they are offered again, but for Discard Changes and
/// Reopen With Encoding, which a draft without a file never offers.
fn second_read_refused() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let page = super::page(&newest(&windows));
    let document = page.document();
    let draft = draft_at(&drafts_of(&kept), &document.draft_id());
    let whole = b"the person's whole text\n".to_vec();
    draft.write(&whole);
    // The consent of the read refused below, given while the text has
    // nothing to lose: a busy document refuses before it is looked at.
    let again = super::pages::consented(&document);
    let restoring = document.clone();
    completed("the draft read", async move {
        restoring
            .load(super::pages::consented(&restoring), None)
            .await
    })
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
    // Every read has a button -- Discard Changes two, the restored file's
    // bar's and the changed bar's Discard Changes and Reload.
    let mut offering: Vec<String> = reads()
        .iter()
        .filter_map(|button| button.action_name().map(|name| name.to_string()))
        .collect();
    offering.sort();
    offering.dedup();
    assert_eq!(offering.len(), atomos_text_editor::page::READS.len());
    // Each read is offered while the page is idle, Discard Changes and
    // Reopen With Encoding not for a draft without a file, Retry only while
    // its bar shows (the review's finding 4): it does not.
    let offered = || {
        reads().iter().all(|button| {
            button.is_sensitive()
                != matches!(
                    button.action_name().as_deref(),
                    Some("page.discard-changes" | "page.reopen-with-encoding" | "page.retry")
                )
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
        completed("a read again", async move {
            reading.load(again, None).await.map(|_| ())
        }),
    );
    let reading = document.clone();
    refused(
        "a read of standard input",
        completed("a read of standard input", async move {
            let input = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(b"x\n"));
            reading.load_stream(input.upcast_ref()).await
        }),
    );
    let saving = document.clone();
    let elsewhere = gio::File::for_path(scratch.path().join("elsewhere.txt"));
    refused(
        "a save",
        completed("a save", async move { saving.save(Some(&elsewhere)).await }),
    );
    assert!(document.loading(), "a refused read ended the read");
    let writing = document.clone();
    completed("the write while reading", async move {
        writing.write_draft().await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(
        draft.text() == Some(whole),
        "the draft was written over while its document was read"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    assert!(offered(), "the reads are not offered again");
    session_ended(&windows);
}

/// An empty page without a file read again, whose draft is not in yet,
/// the store held by another meanwhile, is kept in the session written at
/// quit, as a restored page being read is.
fn read_again_at_quit() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let page = super::page(&newest(&windows));
    let document = page.document();
    assert_eq!(document.char_count(), 0);
    // The store held: reading the draft waits until it is let go.
    let held = store_held(&drafts);
    glib::spawn_future_local({
        let document = document.clone();
        async move {
            let _ = document
                .load(super::pages::consented(&document), None)
                .await;
        }
    });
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
    drop(held);
    until("the read ended", || !document.busy());
    session_ended(&windows);
}

/// A restored page still being read -- its text not in it yet -- is kept
/// in the session written at quit.
fn still_reading() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
    draft_at(&drafts, PAGE_DRAFT).write(b"late text\n");
    // The draft's own lock held: the store holds the draft, and reading it
    // waits until the lock is let go.
    let held = draft_lock_held(&drafts, PAGE_DRAFT);
    let state = State {
        windows: vec![kept_window(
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
    drop(held);
    until("the read ended", || !document.busy());
    assert_eq!(text_of(&document), "late text");
    session_ended(&windows);
}

/// A draft that cannot be written is said in a banner over its page until
/// it is discarded, and in the journal. Quitting a session whose directory
/// cannot be made, or whose file cannot be written, says so in an alert,
/// translated, with why, after each draft that cannot be written either,
/// and in the journal as an error; the window stays; without a window,
/// nothing is shown, and the journal alone says it.
fn unsaved_at_quit() {
    quick_drafts();
    let scratch = scratch();
    // A folder the session's directory cannot be made in.
    let shut = scratch.path().join("shut");
    std::fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", said(&error)));
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test made, closed to provoke"
    )]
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
    let undrafted = journal::awaited(Sought::Message(&TEXT_EDITOR_DRAFT_NOT_WRITTEN));
    assert_eq!(undrafted.priority, Priority::Warning);
    windows.quit();
    let (dialog, heading, body) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    session_unwritten("the program quit");
    let (drafted, directory) = body
        .split_once("\n\n")
        .unwrap_or_else(|| panic!("the draft and the session are not both said: {body}"));
    assert!(drafted.starts_with(&unkept), "{body}");
    assert!(directory.contains("(os error"), "{body}");
    dialog.close();
    drained();
    assert_eq!(windows.list().len(), 1, "the program ended unsaved");
    document.set_modified(false);
    document.discard_draft(atomos_drafts::Ending::Superseded(document.newer()));
    until("the banner hidden", || {
        banner().is_some_and(|banner| !banner.is_revealed())
    });
    assert!(!blocked.exists(), "the session's directory was made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the folder this test made, opened again"
    )]
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    session_ended(&windows);
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    session_blocked(&kept);
    windows.quit();
    let (dialog, heading, body) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    session_unwritten("the program quit");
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
    drained();
    assert_eq!(windows.list().len(), 1, "the program ended unsaved");
    // Once the session can be written again, the window closes.
    std::fs::remove_dir_all(kept.join(model::FILE_NAME))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.close();
    until("the window closed", || windows.list().is_empty());
    // Without a window, a quit that cannot write says it to the journal
    // alone, and opens none.
    session_blocked(&kept);
    windows.quit();
    session_unwritten("the program quit");
    ran_for(WRITE_PAUSE * 3 / 10);
    assert!(registered().windows().is_empty(), "a quit opened a window");
    assert!(kept.join(model::FILE_NAME).join("inside").exists());
    session_ended(&windows);
    fresh_settings();
}

/// The started session of `kept`, once written, has a folder with a file
/// in it take the session file's place, so that the next write of the
/// session is refused. The started session is written a write's pause
/// after its start: the folder takes the place of that file once it is
/// there, so that the write looked at is the one refused. A folder made at
/// the start found the file there wherever the main loop came to it a
/// pause late (the flakes stage's row 7, 2026-12-24). Made beside it and
/// swapped with it in one step, so that no moment leaves the name empty
/// for a write still on its way to take; the session file is then removed
/// by the name it was swapped to.
fn session_blocked(kept: &Path) {
    until("the started session written", || read_state(kept).is_some());
    let beside = kept.join("taking-the-session-s-place");
    written_file(&beside.join("inside"), b"x");
    atomos_syscall_process::replacement::exchanged(
        atomos_syscall_process::replacement::Name::path(&beside),
        atomos_syscall_process::replacement::Name::path(&kept.join(model::FILE_NAME)),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::remove_file(&beside).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// Forgetting an entry and deleting a draft are two calls: forgetting a
/// draft's entry keeps it, and only deleting it as the person agreed takes
/// it away -- not while a page holds it; a file's draft is named by its
/// file; a key of nothing forgets and deletes nothing; clearing the
/// history leaves nothing to clear.
fn history_forgotten() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
    seeded(&drafts, LISTED_DRAFT, b"forgotten\n");
    seeded(&drafts, OTHER_DRAFT, b"a file's\n");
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
    listed(
        &mut state,
        LISTED_DRAFT,
        Title::from_str("Forgotten").ok(),
        None,
        300,
    );
    let file_s = uri(&scratch.path().join("z.txt"));
    listed(&mut state, OTHER_DRAFT, None, Some(file_s.clone()), 400);
    write_state(&kept, &state);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || {
        windows.list().len() == 1 && listed_recents(&windows).len() == 4
    });
    assert!(windows.session().can_clear_history());
    windows.session().forget(LISTED_DRAFT);
    drained();
    assert!(
        draft_held(&drafts, LISTED_DRAFT) && listed_recents(&windows).len() == 4,
        "forgetting an entry deleted its draft"
    );
    // Opened meanwhile, the draft is its page's: deleting it does nothing.
    let window = newest(&windows);
    windows.open_recent(&window, &Recent::draft(LISTED_DRAFT, "Forgotten"));
    let document = of_draft(&windows, LISTED_DRAFT).unwrap_or_else(|| panic!("no page"));
    read_through(&document);
    windows
        .session()
        .delete_draft(LISTED_DRAFT, atomos_drafts::Confirmation::given());
    drained();
    assert!(
        draft_held(&drafts, LISTED_DRAFT),
        "the draft of an open page was deleted"
    );
    document.set_modified(false);
    let page = pages(&windows)
        .into_iter()
        .find(|page| page.document() == document)
        .unwrap_or_else(|| panic!("no page"));
    close(&window, &page);
    windows
        .session()
        .delete_draft(LISTED_DRAFT, atomos_drafts::Confirmation::given());
    until("the draft deleted", || {
        !draft_held(&drafts, LISTED_DRAFT) && listed_recents(&windows).len() == 3
    });
    // A file's draft with no title of its own is asked about by its file's
    // name, and deleted by its file's key; a key of no draft deletes
    // nothing.
    assert_eq!(
        windows.session().draft_of(file_s.as_str()),
        Some((draft(OTHER_DRAFT), "z.txt".to_owned()))
    );
    windows
        .session()
        .delete_draft("nothing", atomos_drafts::Confirmation::given());
    windows
        .session()
        .delete_draft(file_s.as_str(), atomos_drafts::Confirmation::given());
    until("the file's draft deleted", || {
        !draft_held(&drafts, OTHER_DRAFT) && listed_recents(&windows).len() == 2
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

/// The session file keeps its history where GNOME's privacy key says not
/// to remember recent files: the Text Editor remembers the files it opened,
/// and reads no key of GNOME's for it (D-20261229-0227: no compatibility
/// with GNOME for its own sake; D-20261227-1526-23: few settings).
fn history_kept() {
    gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup("org.gnome.desktop.privacy", true))
        .unwrap_or_else(|| panic!("the desktop's privacy schema is not installed"));
    let desktop = gio::Settings::new("org.gnome.desktop.privacy");
    desktop
        .set_boolean("remember-recent-files", false)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let file = scratch.path().join("private.txt");
    written_file(&file, b"private\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&file), None);
    until("the page open", || page_of_file(&windows, &file).is_some());
    windows.quit();
    until("the session written at quit", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    assert!(
        read_state(&kept).is_some_and(|state| state.history.get(&uri(&file)).is_some()),
        "the file opened is not in the history written"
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
        seeded(&drafts_of(&kept), PAGE_DRAFT, b"page draft\n");
        let state = State {
            windows: vec![kept_window(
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
        assert!(draft_held(&drafts_of(&kept), PAGE_DRAFT));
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
    let drafts = drafts_of(&kept);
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
    ran_for(WRITE_PAUSE * 5 / 2);
    assert!(
        !draft_held(&drafts, &gone_draft),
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
    ran_for(WRITE_PAUSE * 5 / 2);
    assert!(
        !kept.join(model::FILE_NAME).exists(),
        "a session gone wrote its file"
    );
    assert!(
        !draft_held(&drafts, &left.draft_id()),
        "a session gone wrote a draft"
    );
    left.insert_at_cursor(" more");
    let writing = left.clone();
    completed(
        "the draft written",
        async move { writing.write_draft().await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        draft_string(&drafts, &left.draft_id()),
        Some("left more\n".to_owned())
    );
    left.discard_draft(atomos_drafts::Ending::Superseded(left.newer()));
    until("the draft deleted", || {
        !draft_held(&drafts, &left.draft_id())
    });
    // Read on its own, its read's end asks no session for a draft.
    let reading = left.clone();
    completed("the read without a session", async move {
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
    let mut window = kept_window(true, Vec::new());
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
