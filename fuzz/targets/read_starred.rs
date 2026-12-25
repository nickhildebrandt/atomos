// SPDX-License-Identifier: GPL-3.0-or-later

//! The starred files' list, read by `atomos-files-model` from the file
//! Files keeps it in (CONTRIBUTING.md 7: every parser boundary; the file
//! lies in the person's data folder, where any program they run may write).
//! What is checked, and nothing more:
//!
//! - the bytes, where they are UTF-8, are read into a list or refused with
//!   an error, never a panic, and the error says itself;
//! - a list read holds no more than `MOST_STARRED` absolute paths, and its
//!   text reads back as the same list.

use atomos_files_model::starred::{MOST_STARRED, Starred};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match Starred::read(input) {
        Ok(list) => {
            assert!(list.len() <= MOST_STARRED, "no more files than the bound");
            assert!(
                list.iter().all(std::path::Path::is_absolute),
                "every starred path is absolute"
            );
            let text = list.text().expect("a list read holds absolute paths");
            let again = Starred::read(&text);
            assert_eq!(again.ok().as_ref(), Some(&list), "a list's text reads back");
        }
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
        eprintln!("read_starred: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
