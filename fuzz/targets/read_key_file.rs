// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SEC-18, REQ-SEC-19, REQ-SEC-20. Technique: property. Oracle: invariant.
//! A key file of the freedesktop.org specifications -- a desktop entry, a
//! `mimeapps.list`, a trash's information file -- read by the one reader
//! of the format, `atomos-desktop-entry` (decision 0342), as GLib's
//! `GKeyFile` reads it, and as a desktop entry held to the Desktop Entry
//! Specification (§7: every parser boundary). Any package's file, and any
//! program's a person runs, may be one. What is checked:
//!
//! - the reading ends in a key file or an error that says its line, never
//!   in a panic;
//! - a key file read is written as one that reads back to its lines, and
//!   each value answers as a string, a list, a list kept whole and a
//!   boolean, or says why not;
//! - a desktop entry read keeps its key file whole, its `Exec` and each
//!   action's are commands that write back to themselves, and each message
//!   is the value of the line it names.

use atomos_desktop_entry::{entry, exec, keyfile};

/// One run: the bytes as a file's contents, which GLib reads as UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let file = match keyfile::read(text) {
        Ok(file) => file,
        Err(error) => {
            assert!(
                error.line().is_some() || text.len() > keyfile::LONGEST,
                "a refusal names its line: {error}"
            );
            return;
        }
    };
    assert_eq!(
        keyfile::read(&file.to_string()).as_ref(),
        Ok(&file),
        "a key file written reads back to its lines"
    );
    for (_, pair) in file.pairs() {
        let value = pair.value();
        // A string without a control character no escape writes is
        // written as a value that reads back as it.
        if let Ok(string) = value.string()
            && let Ok(written) = keyfile::Value::from_string(&string)
        {
            assert_eq!(written.string(), Ok(string), "a string written reads back");
        }
        let _ = (value.list(), value.whole_list(), value.boolean());
    }
    let Ok(read) = entry::read(text) else {
        return;
    };
    assert_eq!(read.key_file(), &file, "an entry keeps its key file whole");
    let commands = read
        .exec()
        .into_iter()
        .chain(read.actions().iter().filter_map(entry::Action::exec));
    for command in commands {
        assert_eq!(
            exec::read(&command.to_string()).as_ref(),
            Ok(command),
            "a command written reads back"
        );
    }
    for message in read.messages() {
        let keyfile::Line::Pair(pair) = &file.lines()[message.line] else {
            panic!("a message names a key's line");
        };
        assert_eq!(pair.key(), message.key.word(), "a message names its key");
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
        eprintln!("read_key_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
