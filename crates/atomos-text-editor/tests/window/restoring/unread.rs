// SPDX-License-Identifier: GPL-3.0-or-later

//! A session file not read yet is never written over, and a quit does not
//! wait for its read: quitting at once leaves the file -- a broken one too
//! -- as it was; quitting while a slow read waits keeps the windows being
//! opened beside it, as a pending session the next start takes in; and a
//! new window asked before the start waits for it.

use std::io::Write as _;
use std::path::Path;

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::wait::ran_for;
use atomos_journal::message::text_editor::TEXT_EDITOR_PENDING_NOT_TAKEN;
use atomos_text_editor::session::{REFUSED_FILE_NAME, WRITE_PAUSE};
use atomos_text_editor_model::session::{self as model, Draft, State, Uri};

use super::session_file::{
    BROKEN, FIRST_DRAFT, LISTED_DRAFT, draft, kept_page, kept_window, position_at, read_state, uri,
    write_state, written_file,
};
use super::{newest, own, read_file, session_ended};
use crate::{said, scratch, until};

/// The tests of this part.
pub(crate) fn unread_tests() -> Vec<Test> {
    vec![
        Test::new(
            "a_quit_before_the_session_is_read_writes_nothing_over_it",
            quit_at_once,
        ),
        Test::new(
            "a_quit_during_a_slow_read_keeps_two_windows_beside_the_session",
            quit_while_reading,
        ),
        Test::new(
            "a_new_window_asked_before_the_start_waits_for_it",
            new_window_first,
        ),
        Test::new(
            "a_pending_session_refused_or_past_the_room_is_set_aside_and_said",
            pending_refused,
        ),
        Test::new(
            "a_quit_after_the_last_window_closed_keeps_its_pages",
            quit_after_last_closed,
        ),
    ]
}

/// A session of a remembered file and a listed draft, ended as it should:
/// what a quit before its read would lose.
fn remembered_session(file: &Path) -> State {
    let mut state = State {
        shutdown: true,
        ..State::default()
    };
    state.history.visit(&uri(file), 100);
    let listed = state.drafts.stash(Draft {
        id: draft(LISTED_DRAFT),
        title: None,
        uri: None,
        stamp: None,
        stashed: 100,
        remnant: false,
        codes: false,
    });
    assert!(listed.is_ok(), "{listed:?}");
    state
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

/// Whether `state` keeps what [`remembered_session`] holds of `file`.
fn keeps(state: &State, file: &Path) -> bool {
    state.history.get(&uri(file)).is_some()
        && state
            .drafts
            .iter()
            .any(|listed| listed.id.as_str() == LISTED_DRAFT)
}

/// The pending sessions under `directory`, by name.
fn pending(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| model::is_pending(name))
                .collect()
        },
    );
    names.sort();
    names
}

/// A quit in the same turn of the main loop as the activation -- before
/// GIO has answered any question of the read -- writes nothing: a session
/// file stays as it was, its history and its listed draft with it, and a
/// broken one is set aside whole by the read, never emptied; no pending
/// session is written, as no window was being opened.
fn quit_at_once() {
    for broken in [false, true] {
        let scratch = scratch();
        let kept = scratch.path().join("kept");
        let seen = scratch.path().join("seen.txt");
        let file = kept.join(model::FILE_NAME);
        if broken {
            written_file(&file, BROKEN);
        } else {
            write_state(&kept, &remembered_session(&seen));
        }
        let windows = own(&kept, true, true);
        windows.activate();
        windows.quit();
        until("the session started", || windows.list().len() == 1);
        // Read as the quit left it: the program ends there, and writes no
        // more.
        windows.session().set_kept(false);
        if broken {
            assert_eq!(
                std::fs::read(kept.join(REFUSED_FILE_NAME)).ok().as_deref(),
                Some(BROKEN),
                "the broken session file is not set aside whole"
            );
        } else {
            let state = read_state(&kept).unwrap_or_else(|| panic!("the session file is gone"));
            assert!(keeps(&state, &seen), "the quit wrote over it: {state:?}");
        }
        assert_eq!(pending(&kept), Vec::<String>::new());
        session_ended(&windows);
    }
}

/// While the start waits for a slow read -- the session file is a FIFO no
/// one writes yet -- two commands name a file each, the second in a new
/// window, and a quit comes: the FIFO stays, and the two windows go into a
/// pending session beside it. Once the read is answered, the next start
/// restores the session's window and both of the pending session's, keeps
/// the history, and deletes the pending session once the session file
/// holds it.
fn quit_while_reading() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let [restored, first, second, seen] = ["restored.txt", "first.txt", "second.txt", "seen.txt"]
        .map(|name| scratch.path().join(name));
    for path in [&restored, &first, &second] {
        written_file(path, b"text\n");
    }
    std::fs::create_dir_all(&kept).unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = kept.join(model::FILE_NAME);
    made_fifo(&file);
    let mut state = remembered_session(&seen);
    state.windows = vec![kept_window(
        true,
        vec![kept_page(
            Some(&restored),
            FIRST_DRAFT,
            position_at(0, 0),
            true,
        )],
    )];
    let windows = own(&kept, true, true);
    windows.command(&[gio::File::for_path(&first)], false, None);
    windows.command(&[gio::File::for_path(&second)], true, None);
    windows.quit();
    until("the pending session written", || pending(&kept).len() == 1);
    // Read as the quit left it: the program ends there, and writes no more.
    windows.session().set_kept(false);
    assert!(
        std::fs::symlink_metadata(&file)
            .is_ok_and(|metadata| std::os::unix::fs::FileTypeExt::is_fifo(&metadata.file_type())),
        "the session file not read was written over"
    );
    let [name] = pending(&kept)
        .try_into()
        .unwrap_or_else(|names: Vec<String>| panic!("{} pending sessions", names.len()));
    let beside = std::fs::read(kept.join(&name))
        .map_err(|error| said(&error))
        .and_then(|bytes| model::read_pending(&bytes).map_err(|error| said(&error)))
        .unwrap_or_else(|why| panic!("{why}"));
    assert!(beside.shutdown);
    let files: Vec<Vec<Option<Uri>>> = beside
        .windows
        .iter()
        .map(|window| window.pages.iter().map(|page| page.uri.clone()).collect())
        .collect();
    assert_eq!(
        files,
        [[Some(uri(&first))], [Some(uri(&second))]],
        "the two windows being opened are not kept beside"
    );
    let json = state
        .json()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    handed_over(&file, &json);
    until("the start ended", || windows.session().started());
    session_ended(&windows);
    std::fs::remove_file(&file).unwrap_or_else(|error| panic!("{}", said(&error)));
    write_state(&kept, &state);
    let restarted = own(&kept, true, true);
    restarted.activate();
    until("the session's window and the pending ones restored", || {
        [&restored, &first, &second]
            .iter()
            .all(|path| read_file(&restarted, path).is_some())
    });
    assert_eq!(restarted.list().len(), 3, "not a window each");
    until(
        "the pending session deleted once the session holds it",
        || {
            pending(&kept).is_empty()
                && read_state(&kept)
                    .is_some_and(|written| keeps(&written, &seen) && written.windows.len() == 3)
        },
    );
    session_ended(&restarted);
}

/// A new window asked of a program whose session has not started -- the
/// desktop's New Window starts the program for it alone -- is made once
/// the session is read, not before: closing it then writes the session as
/// ended with its history and its listed draft.
fn new_window_first() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let seen = scratch.path().join("seen.txt");
    write_state(&kept, &remembered_session(&seen));
    let windows = own(&kept, true, false);
    windows.new_window();
    assert!(
        windows.list().is_empty(),
        "a window was made before the session was read"
    );
    until("the new window", || windows.list().len() == 1);
    assert!(windows.session().started());
    newest(&windows).close();
    until("the session written as ended", || {
        read_state(&kept).is_some_and(|state| state.shutdown)
    });
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert!(
        keeps(&state, &seen),
        "the session was written over: {state:?}"
    );
    session_ended(&windows);
}

/// Pending sessions the start cannot take in whole: one past the session's
/// room -- a session of the most windows a session holds -- leaves its
/// window out and is deleted once the session is written; a broken one is
/// set aside under its name and `.refused`; one that cannot be set aside
/// stays; a folder of a pending session's name is no pending session, and
/// is left alone; a socket of one, which no read opens, is set aside as a
/// broken one is. The journal says each, in the order of their names, by
/// what happened and never by a name.
fn pending_refused() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let named = scratch.path().join("named.txt");
    written_file(&named, b"named\n");
    let state = State {
        shutdown: true,
        windows: (1..=model::MOST_WINDOWS)
            .map(|number| {
                let id = format!("{number:08x}-0000-4000-8000-000000000000");
                kept_window(
                    number == 1,
                    vec![kept_page(None, &id, position_at(0, 0), true)],
                )
            })
            .collect(),
        ..State::default()
    };
    write_state(&kept, &state);
    let [past, broken, folder, staying, socket] = [1, 2, 3, 4, 5].map(model::pending_name);
    let beside = model::Pending {
        windows: vec![kept_window(
            true,
            vec![kept_page(
                Some(&named),
                FIRST_DRAFT,
                position_at(0, 0),
                true,
            )],
        )],
        shutdown: true,
    };
    let json = beside
        .json()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    written_file(&kept.join(&past), &json);
    written_file(&kept.join(&broken), BROKEN);
    written_file(&kept.join(&folder).join("inside"), b"x");
    written_file(&kept.join(&staying), BROKEN);
    written_file(
        &kept.join(format!("{staying}.refused")).join("inside"),
        b"x",
    );
    // A socket, which no read opens: made as a node of its own beside the
    // session, bound by no one, which a read meets as it meets a bound one.
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        kept.join(&socket),
        atomos_syscall::fs::FileType::Socket,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let windows = own(&kept, true, false);
    windows.activate();
    until("the session started", || windows.list().len() == 1);
    // Each said by what happened, never by its name (C-JOURNAL-3).
    for said in [
        "windows past the session's room, left out: 1",
        "it is set aside under its name and .refused",
        "it stays, not set aside: ",
        "it is set aside under its name and .refused",
    ] {
        let entry = journal::awaited(Sought::Message(&TEXT_EDITOR_PENDING_NOT_TAKEN));
        assert!(
            entry.text.contains(said)
                && [&past, &broken, &staying, &socket]
                    .iter()
                    .all(|name| !entry.text.contains(name.as_str())),
            "{}",
            entry.text
        );
    }
    assert_eq!(
        std::fs::read(kept.join(format!("{broken}.refused")))
            .ok()
            .as_deref(),
        Some(BROKEN)
    );
    until(
        "the pending session taken in deleted once the session is written",
        || pending(&kept) == [folder.clone(), staying.clone()],
    );
    assert!(kept.join(&folder).join("inside").exists());
    assert!(
        std::fs::symlink_metadata(kept.join(format!("{socket}.refused")))
            .is_ok_and(|metadata| std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type())),
        "the socket is not set aside"
    );
    session_ended(&windows);
}

/// A quit after the last window's closing wrote the session as ended --
/// the program still running a moment, as its writes hold it -- writes
/// nothing more: the window's page stays in the session, not written over
/// by a session of no window.
fn quit_after_last_closed() {
    let scratch = scratch();
    let kept = scratch.path().join("kept");
    let named = scratch.path().join("named.txt");
    written_file(&named, b"named\n");
    let windows = own(&kept, true, true);
    windows.command(&[gio::File::for_path(&named)], false, None);
    until("the file opened", || read_file(&windows, &named).is_some());
    let holds_page = |state: &State| {
        state
            .windows
            .iter()
            .flat_map(|window| &window.pages)
            .any(|page| page.uri.as_ref() == Some(&uri(&named)))
    };
    newest(&windows).close();
    until("the session written as ended", || {
        read_state(&kept).is_some_and(|state| state.shutdown && holds_page(&state))
    });
    windows.quit();
    ran_for(WRITE_PAUSE * 2);
    let state = read_state(&kept).unwrap_or_else(|| panic!("no session"));
    assert!(
        state.shutdown && holds_page(&state),
        "the quit wrote the window's page out: {state:?}"
    );
    session_ended(&windows);
}
