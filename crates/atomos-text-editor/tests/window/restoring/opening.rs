// SPDX-License-Identifier: GPL-3.0-or-later

//! What a window is being opened with, kept by the session until the window
//! holds it: a command's files while the program asks what each is, and the
//! session file's windows while their pages are looked for. A quit, or the
//! last window's closing, in between writes them in the session file as it
//! ends, and the next start restores them.

use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::until_undrained;
use atomos_text_editor::application::Windows;
use atomos_text_editor_model::session::{State, Uri};

use super::session_file::{
    FIRST_DRAFT, UNUSED_DRAFT, kept_page, kept_window, position_at, read_state, uri, write_state,
    written_file,
};
use super::{newest, own, page_of_file, read_file, session_ended};
use crate::{said, scratch, until};

/// The tests of this part.
pub(super) fn opening_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_command_s_files_are_kept_while_the_program_asks_what_each_is",
            command_asked,
        ),
        Test::new(
            "the_session_s_windows_are_kept_while_their_pages_are_looked_for",
            restoring_asked,
        ),
    ]
}

/// The addresses `state` keeps: of its windows' pages and folders.
fn kept_addresses(state: &State) -> Vec<Uri> {
    state
        .windows
        .iter()
        .flat_map(|window| {
            window
                .pages
                .iter()
                .filter_map(|page| page.uri.clone())
                .chain(window.folder.clone())
        })
        .collect()
}

/// Whether a window of `windows` shows `folder` in its folder pane.
fn shows_folder(windows: &Windows, folder: &Path) -> bool {
    let wanted = gio::File::for_path(folder);
    windows.list().iter().any(|window| {
        window
            .folder_pane()
            .folder()
            .is_some_and(|shown| shown.equal(&wanted))
    })
}

/// A command's file and folder are kept from the moment the command is
/// taken: a quit, or the last window's closing, in the same turn of the
/// main loop as the command -- before the command has asked what each is,
/// as GIO answers a question in a later turn -- writes them in the session
/// file as it ends, and the next start restores the file as a page and the
/// folder in the folder pane. The command then goes on, and opens both.
fn command_asked() {
    for quit in [true, false] {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        let named = scratch.path().join("named.txt");
        let folder = scratch.path().join("folder");
        written_file(&named, b"named\n");
        std::fs::create_dir(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
        let windows = own(&kept, true, true);
        windows.activate();
        // Run no further: the session's first write, which its start
        // queued, waits for its pause, and the end below writes first.
        until_undrained("the session started", || windows.list().len() == 1);
        windows.command(
            &[gio::File::for_path(&named), gio::File::for_path(&folder)],
            false,
            None,
        );
        if quit {
            windows.quit();
        } else {
            newest(&windows).close();
        }
        until_undrained("the session written as it ends", || {
            read_state(&kept).is_some_and(|state| state.shutdown)
        });
        // Read as the end wrote it, the session written no more after.
        windows.session().set_kept(false);
        let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
        let addresses = kept_addresses(&state);
        assert!(
            addresses.contains(&uri(&named)) && addresses.contains(&uri(&folder)),
            "{}: the command's file and folder are not kept: {state:?}",
            if quit { "quit" } else { "last window closed" }
        );
        for _ in 0..300 {
            if read_file(&windows, &named).is_some() && shows_folder(&windows, &folder) { break; }
            glib::MainContext::default().iteration(false);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        eprintln!("DIAG quit={quit} windows={} pages={:?} read={} page={} folder={} started={}",
            windows.list().len(),
            super::shown::pages(&windows).iter().map(|p| (p.document().file().map(|f| f.uri().to_string()), p.document().busy(), p.document().char_count())).collect::<Vec<_>>(),
            read_file(&windows, &named).is_some(), page_of_file(&windows, &named).is_some(), shows_folder(&windows, &folder), windows.session().is_started());
        until("the command's file and folder open", || {
            read_file(&windows, &named).is_some() && shows_folder(&windows, &folder)
        });
        session_ended(&windows);
        let restarted = own(&kept, true, true);
        restarted.activate();
        until("the file and the folder restored", || {
            read_file(&restarted, &named).is_some() && shows_folder(&restarted, &folder)
        });
        assert!(
            page_of_file(&restarted, &folder).is_none(),
            "the folder is restored as a document"
        );
        session_ended(&restarted);
    }
}

/// The windows of the session file are kept from the moment the start has
/// read it until each is made: a quit once the start has read it -- what a
/// draft's write cut short left is swept then -- and before its window is
/// made,
/// which waits until its pages are looked for, writes the window in the
/// session file as it ends, and the next start restores it.
fn restoring_asked() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let named = scratch.path().join("restored.txt");
    written_file(&named, b"restored\n");
    // What a write cut short left in the store, which the start sweeps
    // once it has read the session file.
    let drafts = crate::drafts_of(&kept);
    crate::seeded(&drafts, UNUSED_DRAFT, b"unused\n");
    let cut_short = drafts
        .join(UNUSED_DRAFT)
        .join(format!("{}c07", atomos_drafts::STAGING));
    written_file(&cut_short, b"cut short\n");
    // Not ended as it should, so that the session file the end writes is
    // told from it.
    let state = State {
        shutdown: false,
        windows: vec![kept_window(
            true,
            vec![kept_page(
                Some(&named),
                FIRST_DRAFT,
                position_at(0, 0),
                true,
            )],
        )],
        ..State::default()
    };
    write_state(&kept, &state);
    let windows = own(&kept, true, true);
    windows.activate();
    until_undrained("the session file read", || !cut_short.exists());
    assert!(
        windows.list().is_empty(),
        "a window was made before the quit"
    );
    windows.quit();
    until_undrained("the session written as it ends", || {
        read_state(&kept).is_some_and(|written| written.shutdown)
    });
    // Read as the end wrote it, the session written no more after.
    windows.session().set_kept(false);
    let written = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert_eq!(
        written.windows, state.windows,
        "the session's windows are not kept"
    );
    until("the window restored", || {
        read_file(&windows, &named).is_some()
    });
    session_ended(&windows);
    let restarted = own(&kept, true, true);
    restarted.activate();
    until("the window restored again", || {
        read_file(&restarted, &named).is_some()
    });
    session_ended(&restarted);
}
