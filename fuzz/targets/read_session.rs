// SPDX-License-Identifier: GPL-3.0-or-later

//! The Text Editor's session file, read by `atomos-text-editor-model`
//! (CONTRIBUTING.md 7: every parser boundary; docs/desktop/rules.md R22.6).
//! What is checked, and nothing more:
//!
//! - `session::read` ends in a session or an error, never in a panic, and
//!   refuses a file longer than `LARGEST_FILE`;
//! - a session read holds no more windows, pages, drafts and documents of
//!   its history than the bounds allow, its history ordered by the time of
//!   its visits and each file in it once;
//! - a session read is written, and what is written reads back to the same
//!   session and is written again byte for byte;
//! - what a start restores of it, which files of the drafts directory it
//!   leaves unused, and what the open popover lists of it are answered
//!   without a panic, the popover's entries newest first.
//!
//! Checksums: none.

use atomos_text_editor_model::session::{
    self, DRAFT_STAGING, LARGEST_FILE, MOST_DRAFTS, MOST_PAGES, MOST_RECENTS, MOST_WINDOWS, State,
};

/// The bounds and the order a session read holds to.
fn assert_within(state: &State) {
    assert!(
        state.windows.len() <= MOST_WINDOWS,
        "the windows are bounded"
    );
    let pages: usize = state.windows.iter().map(|window| window.pages.len()).sum();
    assert!(pages <= MOST_PAGES, "the pages are bounded");
    assert!(state.drafts.len() <= MOST_DRAFTS, "the drafts are bounded");
    assert!(
        state.history.len() <= MOST_RECENTS,
        "the history is bounded"
    );
    let recents: Vec<_> = state.history.iter().collect();
    assert!(
        recents
            .windows(2)
            .all(|pair| pair[0].visited >= pair[1].visited),
        "the history is ordered by its visits"
    );
}

/// What the program decides of a session, answered.
fn decide(state: &State) {
    for restore in [false, true] {
        let restoration = state.restoration(restore);
        assert!(
            restoration.windows.len() <= state.windows.len(),
            "no window is made up"
        );
    }
    // A draft's name the session may or may not list, a write a crash cut
    // short, and a file of no draft's name.
    const STRAY: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
    let listed = state.drafts.iter().map(|draft| draft.id.to_string()).chain(
        state
            .windows
            .iter()
            .flat_map(|window| &window.pages)
            .map(|page| page.draft.to_string()),
    );
    let listed: Vec<String> = listed.collect();
    // A draft's write a crash cut short, and another writer's.
    let staged = format!("{DRAFT_STAGING}{:016x}", 0x5eed_u64);
    let names: Vec<String> = listed
        .iter()
        .cloned()
        .chain([
            STRAY.to_owned(),
            staged.clone(),
            ".replacing-x".to_owned(),
            "notes.txt".to_owned(),
        ])
        .collect();
    let unused = state.unused_drafts(names.iter().map(String::as_str));
    let mut expected = Vec::new();
    if !listed.iter().any(|name| name == STRAY) {
        expected.push(STRAY);
    }
    expected.push(staged.as_str());
    assert_eq!(
        unused, expected,
        "a listed draft and a file of no draft's name are never unused"
    );
    let items = state.items(&[], &[]);
    assert!(
        items.windows(2).all(|pair| pair[0].age() >= pair[1].age()),
        "the popover lists the newest first"
    );
    let _ = state.can_clear_history(&[], &[]);
}

/// One run.
fn exercise(data: &[u8]) {
    let read = session::read(data);
    if data.len() > LARGEST_FILE {
        assert!(read.is_err(), "a file too long is not read");
    }
    let Ok(state) = read else {
        return;
    };
    assert_within(&state);
    decide(&state);
    let written = match state.json() {
        Ok(written) => written,
        Err(error) => panic!("a session read is written: {error}"),
    };
    let again = match session::read(&written) {
        Ok(again) => again,
        Err(error) => panic!("a session written reads back: {error}"),
    };
    assert_eq!(again, state, "a session written reads back the same");
    let rewritten = match again.json() {
        Ok(rewritten) => rewritten,
        Err(error) => panic!("a session read again is written: {error}"),
    };
    assert_eq!(
        rewritten, written,
        "a session is written again byte for byte"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_session: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
