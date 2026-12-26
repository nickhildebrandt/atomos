// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R14.3, R18.2. Technique: syntax, fuzzed. Oracle: invariant.
//!
//! What any app's desktop entry declares of an action on files (decision
//! 0329), read by `atomos-shell-model`'s `FileAction::read` (§7: every
//! parser boundary): the input is a group of keys, one `key=value` per
//! line, as a desktop entry's reader hands them over, unescaped. Then the
//! action read, and a fixed second one, are offered for a selection of
//! the types the input's last line names, one per `;`.
//!
//! What is checked: nothing panics; an action read keeps every bound --
//! its name within its characters and showing no control character, its
//! types within their number, its count from one up to the most files --
//! and what a menu offers takes the selection, shows at most `SHOWN` and
//! never two of one name.

use atomos_shell_model::file_action::{
    self, ANY_FILE, Declared, FileAction, MOST_FILES, NAME_CHARACTERS, SHOWN, TYPES,
};

/// GIO's answer, as far as the target needs it: a type is its own, a type
/// of a media type is of its `/*`, and every file but a folder is of
/// [`ANY_FILE`].
fn is_a(content_type: &str, other: &str) -> bool {
    content_type == other
        || other
            .strip_suffix("/*")
            .is_some_and(|media| content_type.split('/').next() == Some(media))
        || (other == ANY_FILE && !content_type.starts_with("inode/"))
}

fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let lines: Vec<&str> = text.split('\n').collect();
    let group: Vec<(String, String)> = lines
        .iter()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let Ok(action) = FileAction::read(&group) else {
        return;
    };
    assert!(!action.name().is_empty());
    assert!(action.name().chars().count() <= NAME_CHARACTERS);
    assert!(
        action
            .name()
            .chars()
            .all(|character| !character.is_control())
    );
    assert!(!action.types().is_empty() && action.types().len() <= TYPES);
    let count = action.count();
    assert!(1 <= count.least() && count.least() <= count.most() && count.most() <= MOST_FILES);
    let other: Vec<(String, String)> = [
        ("Name", "Open"),
        ("Action", "open"),
        ("MimeType", ANY_FILE),
        ("Count", "1-"),
    ]
    .iter()
    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
    .collect();
    let Ok(other) = FileAction::read(&other) else {
        unreachable!("the fixed action reads");
    };
    let all = [
        Declared {
            app: "a.desktop".to_owned(),
            action,
        },
        Declared {
            app: "b.desktop".to_owned(),
            action: other,
        },
    ];
    let chosen: Vec<&str> = lines
        .last()
        .map(|last| last.split(';').collect())
        .unwrap_or_default();
    let offer = file_action::offer(&all, &chosen, &["_Copy"], is_a);
    assert!(offer.shown.len() <= SHOWN);
    let mut names: Vec<String> = vec![file_action::folded("_Copy")];
    for declared in offer.shown.iter().chain(&offer.more) {
        assert!(declared.action.takes(&chosen, &is_a).is_some());
        let name = file_action::folded(declared.action.name());
        assert!(!names.contains(&name));
        names.push(name);
    }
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
        eprintln!("read_file_action: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
