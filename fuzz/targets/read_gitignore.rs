// SPDX-License-Identifier: GPL-3.0-or-later

//! A `.gitignore` file, read by `atomos-text-editor-model` in place of Git,
//! which the Text Editor neither runs nor links (CONTRIBUTING.md 7: every
//! parser boundary; the Text Editor's folder pane reads the `.gitignore`
//! files of any folder a person opens, which anybody's repository may
//! hold). What is checked, and nothing more:
//!
//! - the bytes, UTF-8 or not, are read into rules or refused with an
//!   error, never a panic, and the error says itself;
//! - rules read hold to their bound: no more patterns than
//!   `MAXIMUM_PATTERNS`; and the rules in force below hold to theirs: the
//!   file taken again a directory down is refused exactly where both
//!   copies together pass `MAXIMUM_PATTERNS` or `MAXIMUM_FILE_LENGTH`
//!   bytes of patterns;
//! - the rules answer for a few fixed entries, and for names and a path
//!   made of the input's own lines, so that its patterns meet names of
//!   their kind; that the answer comes within AFL's timeout, however the
//!   patterns' asterisks combine, is the bound the reader promises;
//! - a directory the rules ignore is excluded once descended into, and
//!   everything below an excluded directory is ignored.
//!
//! Checksums: none.

use atomos_text_editor_model::gitignore::{self, Ignores, MAXIMUM_FILE_LENGTH, MAXIMUM_PATTERNS};

/// The fixed entries asked of the rules, of the usual kinds, and a name
/// that is no UTF-8.
const ENTRIES: &[&[u8]] = &[
    b"a", b"src", b"target", b".hidden", b"a b", b"main.rs", b"caf\xe9",
];

/// The most lines of the input taken as names, and the most directories
/// of the path its last line names.
const MOST_NAMES: usize = 16;

/// The longest name a directory lists, in bytes: Linux's `NAME_MAX`.
const LONGEST_NAME: usize = 255;

/// The longest path below the rules' directory asked about, in bytes: the
/// path the matcher's worst case was measured at (the model's
/// `gitignore` documentation), so that a run stays within the time the
/// fuzzer allows; longer paths are the measurement's own.
const LONGEST_PATH: usize = 1023;

/// A line of the input made a name a directory could list: without `/`
/// and nought, at most `LONGEST_NAME` bytes, never empty.
fn name_of(line: &[u8]) -> Option<Vec<u8>> {
    let name: Vec<u8> = line
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'/' | 0))
        .take(LONGEST_NAME)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The entry `name` asked as a file and as a directory, and the directory
/// descended into: one the rules ignore is excluded, and below an
/// excluded one everything is ignored.
fn ask(ignores: &Ignores, name: &[u8]) -> Ignores {
    let _ = ignores.is_ignored(name, false);
    let below = ignores.descend(name, None);
    assert_eq!(
        below.is_excluded(),
        ignores.is_ignored(name, true),
        "a directory is excluded exactly where it is ignored"
    );
    if below.is_excluded() {
        for entry in ENTRIES {
            assert!(
                below.is_ignored(entry, false),
                "below an excluded directory"
            );
            assert!(below.is_ignored(entry, true), "below an excluded directory");
        }
    }
    below
}

/// The rules answer for the fixed entries, for each of the input's first
/// lines as a name, and along the path its last line names.
fn apply(rules: &gitignore::Rules, input: &[u8]) {
    assert!(
        rules.len() <= MAXIMUM_PATTERNS,
        "no more patterns than the bound"
    );
    let root = Ignores::root(Some(rules.clone()));
    for entry in ENTRIES {
        let below = ask(&root, entry);
        for inner in ENTRIES {
            let _ = ask(&below, inner);
        }
    }
    let lines = || input.split(|byte| *byte == b'\n');
    for name in lines().take(MOST_NAMES).filter_map(name_of) {
        let _ = ask(&root, &name);
    }
    let twice = root.descend("twice", Some(rules.clone()));
    assert_eq!(
        twice.refusal().is_some(),
        !root.is_ignored("twice", true)
            && (2 * rules.len() > MAXIMUM_PATTERNS || 2 * rules.length() > MAXIMUM_FILE_LENGTH),
        "the rules in force refused exactly beyond their bounds"
    );
    if let Some(last) = lines().next_back() {
        let mut directory = root.descend("deep", Some(rules.clone()));
        let mut length = "deep".len();
        for part in last
            .split(|byte| *byte == b'/')
            .take(MOST_NAMES)
            .filter_map(name_of)
        {
            length += 1 + part.len();
            if length > LONGEST_PATH {
                break;
            }
            directory = ask(&directory, &part);
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    match gitignore::read(data) {
        Ok(rules) => apply(&rules, data),
        Err(error) => assert!(!error.to_string().is_empty(), "an error says itself"),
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
        eprintln!("read_gitignore: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
