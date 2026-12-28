// SPDX-License-Identifier: GPL-3.0-or-later

//! The session kept between runs: a new document's draft is written a
//! moment after its text changes, readable by its owner alone, listed in
//! the session file, and restored by the next session; the open popover
//! lists the drafts and documents not open, and forgets them on request.

use std::os::unix::fs::PermissionsExt as _;

use atomos_desktop_testkit::harness::Test;
use atomos_text_editor::application::Windows;
use atomos_text_editor::session::Session;
use atomos_text_editor_model::session as model;
use gtk::prelude::*;

use super::{
    drained, fresh_settings, opened, page, registered, said, session, session_directory, text_of,
    until, window,
};

/// The tests of this part.
pub(super) fn kept_session_tests() -> Vec<Test> {
    vec![
        Test::new("a_draft_is_written_privately_and_restored", draft_restored),
        Test::new("the_open_popover_lists_and_forgets", recents),
    ]
}

/// A new document's text is in a draft readable by its owner alone, which
/// the session file lists before it is written -- a draft its session does
/// not list is deleted at the next start --, with its page; and a new
/// session restores it.
fn draft_restored() {
    let settings = fresh_settings();
    settings
        .set_uint(atomos_text_editor::settings::keys::AUTO_SAVE_DELAY, 1)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let document = page(&window).document();
    document.insert_at_cursor("kept text");
    let drafts = super::drafts_of(&session_directory());
    let draft = super::draft_at(&drafts, &document.draft_id());
    let state_file = session_directory().join(model::FILE_NAME);
    let listed = || {
        std::fs::read(&state_file)
            .ok()
            .and_then(|bytes| model::read(&bytes).ok())
            .is_some_and(|state| {
                state
                    .drafts
                    .iter()
                    .any(|listed| listed.id.as_str() == document.draft_id())
            })
    };
    until("the draft written", || {
        let written = draft.exists();
        assert!(
            !written || listed(),
            "the draft was written before its session lists it"
        );
        draft.string().is_some_and(|text| text == "kept text\n")
    });
    let directory = drafts.join(document.draft_id());
    let mode = std::fs::metadata(directory.join(atomos_drafts::INDEX))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "the draft is readable by others: {mode:o}");
    let directory_mode = std::fs::metadata(&directory)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    assert_eq!(
        directory_mode & 0o077,
        0,
        "the draft's directory is open to others: {directory_mode:o}"
    );
    until("the session written", || {
        std::fs::read(&state_file)
            .ok()
            .and_then(|bytes| model::read(&bytes).ok())
            .is_some_and(|state| {
                state
                    .windows
                    .iter()
                    .flat_map(|kept| &kept.pages)
                    .any(|kept| kept.draft.as_str() == document.draft_id())
            })
    });
    let restoring = Session::new(
        &settings,
        &session_directory(),
        &super::drafts_of(&session_directory()),
    );
    restoring.set_application(&registered());
    restoring.set_kept(true);
    restoring.set_restore_pages(true);
    let restored = Windows::new(&restoring, &crate::fixture("file-actions"));
    restored.activate();
    until("the session restored", || {
        restored
            .list()
            .iter()
            .flat_map(atomos_text_editor::window::Window::pages)
            .any(|shown| {
                let restored_document = shown.document();
                restored_document.draft_id() == document.draft_id()
                    && text_of(&restored_document) == "kept text"
            })
    });
    for shown in restored.list() {
        for page in shown.pages() {
            page.document().set_modified(false);
        }
        shown.destroy();
    }
    document.set_modified(false);
    window.destroy();
    fresh_settings();
    drained();
}

/// A closed file is listed by the open popover; forgetting it removes it.
fn recents() {
    let scratch = tempfile::tempdir().unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (_, file) = opened(&window, scratch.path(), "recent.txt", b"recent\n");
    let listed = || {
        let recents = session().recents();
        (0..recents.n_items())
            .filter_map(|index| {
                recents
                    .item(index)
                    .and_downcast::<atomos_text_editor::recent::Recent>()
            })
            .any(|recent| recent.file().is_some_and(|known| known.equal(&file)))
    };
    assert!(!listed(), "an open file is not listed");
    super::activate(&window, "win.close-current-page");
    until("the file listed", listed);
    session().forget(&file.uri());
    until("the file forgotten", || !listed());
    window.destroy();
}
