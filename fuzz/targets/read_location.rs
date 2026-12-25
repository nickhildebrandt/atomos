// SPDX-License-Identifier: GPL-3.0-or-later

//! A location a person types into Files's path bar or hands it on the
//! command line, read by `atomos-files-model` as GNOME Files 52's location
//! entry and GIO read it (CONTRIBUTING.md 7: every parser boundary; any
//! text can be typed, and a link another program hands on is anybody's).
//! What is checked, and nothing more:
//!
//! - the bytes, where they are UTF-8, are read into a location or refused
//!   with an error, never a panic, and the error says itself;
//! - a folder read is absolute, lexical and shorter than `PATH_MAX`, and
//!   its URI reads back as the same folder;
//! - the input read as a `file:` URI alone is a lexical path or a refusal.

use std::path::Path;

use atomos_files_model::location::{self, Location, PATH_MAX};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let current = Path::new("/home/ann/Documents");
    let home = Path::new("/home/ann");
    match location::read(input, current, home) {
        Ok(found) => {
            if let Location::Folder(path) = &found {
                assert!(path.is_absolute(), "a folder is absolute");
                assert_eq!(&location::lexical(path), path, "a folder is lexical");
                assert!(path.as_os_str().len() < PATH_MAX, "a folder fits a path");
            }
            let uri = location::uri(&found).expect("a location read has a URI");
            let again = location::read(&uri, current, home);
            assert_eq!(again.as_ref(), Ok(&found), "a location's URI reads back");
        }
        Err(error) => assert!(!error.to_string().is_empty(), "an error says itself"),
    }
    if let Ok(path) = location::path_of_uri(input) {
        assert_eq!(location::lexical(&path), path, "a URI's path is lexical");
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
        eprintln!("read_location: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
