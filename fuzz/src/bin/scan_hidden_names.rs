// SPDX-License-Identifier: GPL-3.0-or-later

//! A folder's `.hidden` file, its names taken by `atomos-files-model` as
//! GIO takes them for GNOME Files 52 (CONTRIBUTING.md 7: every parser
//! boundary; any folder Files shows may hold one, written by anybody who
//! can write there). Every input has a meaning, so the function is no
//! parser and the target is no `read_` (§5d rule 17). What is checked,
//! and nothing more:
//!
//! - the bytes are taken without a panic, and within AFL's timeout however
//!   many lines they hold;
//! - every name taken is a line of the input that can name an entry: not
//!   empty, no slash, no longer than `NAME_MAX`, within the bytes read;
//! - a name taken hides an entry of that name.
//!
//! Checksums: none.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use atomos_files_model::listing::{LONGEST_HIDDEN_FILE, hidden_names, is_hidden};

/// One run.
fn exercise(data: &[u8]) {
    let names = hidden_names(data);
    let read = usize::try_from(LONGEST_HIDDEN_FILE).unwrap_or(usize::MAX);
    let lines: BTreeSet<&[u8]> = data[..data.len().min(read)]
        .split(|byte| *byte == b'\n')
        .collect();
    for name in &names {
        let bytes = name.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= 255,
            "a name an entry can have"
        );
        assert!(!bytes.contains(&b'/'), "no slash in a name");
        assert!(lines.contains(bytes), "a name is a line read");
        assert!(
            is_hidden(OsStr::from_bytes(bytes), &names),
            "a name taken hides"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
