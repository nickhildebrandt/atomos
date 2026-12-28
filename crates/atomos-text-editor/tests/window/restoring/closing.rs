// SPDX-License-Identifier: GPL-3.0-or-later

//! The last window of a kept session closed: it stays until its drafts and
//! its session are written, says when they cannot be, and asks about text
//! typed meanwhile; a draft the store refused is written once it can be,
//! with no edit after.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_text_editor::messages;
use atomos_text_editor_model::session as model;

use super::session_file::{read_state, uri, written_file};
use super::{
    draft_string, drafts_of, drained, fresh_settings, newest, own, quick_drafts, read_file, said,
    scratch, session_alert, session_blocked, session_ended, session_unwritten, until,
};

/// The tests of what is kept where a write fails.
pub(super) fn failing_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_last_window_stays_until_its_session_is_written",
            last_window_kept_until_written,
        ),
        Test::new(
            "a_draft_that_could_not_be_written_is_written_once_it_can",
            drafted_once_writable,
        ),
        Test::new(
            "text_typed_while_the_last_window_s_session_is_written_is_asked_about",
            typed_while_written,
        ),
    ]
}

/// Verifies: R22.13 -- nothing of the person's goes unkept with the last
/// window. Technique: fault injection -- a folder in the session file's
/// place refuses the write the last window's closing makes first; then
/// taken away. Oracle: the window stays, an alert in it says the session
/// was not saved, and the journal says why as an error; once the file can
/// be written, the closing closes it, and the session written as ended
/// keeps its page (the dropped write of before: the windows' pages, their
/// cursors and the drafts' list, which the next start restores).
fn last_window_kept_until_written() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let path = scratch.path().join("kept.txt");
    written_file(&path, b"kept\n");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    windows.open(&window, &gio::File::for_path(&path), None);
    until("the file open", || read_file(&windows, &path).is_some());
    session_blocked(&kept);
    window.close();
    let (dialog, heading, _) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SESSION_UNSAVED));
    session_unwritten("its last window closed");
    dialog.close();
    drained();
    assert_eq!(windows.list().len(), 1, "the last window closed unsaved");
    assert!(read_file(&windows, &path).is_some(), "its page went");
    std::fs::remove_dir_all(kept.join(model::FILE_NAME))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    window.close();
    until("the window closed", || windows.list().is_empty());
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session written"));
    assert!(state.shutdown, "the session is not written as ended");
    assert!(
        state
            .windows
            .iter()
            .flat_map(|kept| &kept.pages)
            .any(|page| page.uri == Some(uri(&path))),
        "the last window's page was not kept"
    );
    session_ended(&windows);
}

/// Verifies: R22.13 -- autosave re-arms after a failed write. Technique:
/// fault injection -- a file in the store's place refuses the draft's
/// write, then a file in the draft's place, each taken away with no edit
/// after. Oracle: the draft's failure is said on the document, the later
/// one as it comes, and once the store can be written, the draft is read
/// back with the text typed and the failure is gone.
fn drafted_once_writable() {
    quick_drafts();
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let drafts = drafts_of(&kept);
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    written_file(&drafts, b"in the store's place");
    let document = super::super::page(&newest(&windows)).document();
    document.insert_at_cursor("kept once it can be");
    until("the draft refused", || document.draft_failed());
    std::fs::remove_file(&drafts).unwrap_or_else(|error| panic!("{}", said(&error)));
    let draft_place = drafts.join(document.draft_id());
    written_file(&draft_place, b"in the draft's place");
    until("the draft refused again", || {
        document
            .draft_failure()
            .is_some_and(|failure| failure.message().contains("could not be written"))
    });
    std::fs::remove_file(&draft_place).unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the draft written", || {
        draft_string(&drafts, &document.draft_id()).as_deref() == Some("kept once it can be\n")
    });
    until("the failure gone", || !document.draft_failed());
    session_ended(&windows);
    fresh_settings();
}

/// Verifies: R22.13; R7.1. Technique: state transition -- the last
/// window of a kept session closed, its page edited before the write its
/// closing began has run. Oracle: specification -- the window stays and
/// asks about the edit as any closing asks; cancelled, it stays with its
/// text, which the draft written before the window would have gone holds.
fn typed_while_written() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    let window = newest(&windows);
    let document = super::super::page(&window).document();
    window.close();
    document.insert_at_cursor("typed while written");
    let (dialog, heading, _) = session_alert(&window);
    assert_eq!(heading, messages::translated(messages::SAVE_CHANGES));
    dialog.close();
    drained();
    assert_eq!(windows.list(), [window], "the window went over the edit");
    assert!(document.is_modified(), "the edit was dropped");
    assert_eq!(
        draft_string(&drafts_of(&kept), &document.draft_id()).as_deref(),
        Some("typed while written\n")
    );
    session_ended(&windows);
}
