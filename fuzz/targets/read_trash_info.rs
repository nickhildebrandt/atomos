// SPDX-License-Identifier: GPL-3.0-or-later

//! A trash's information file (`.trashinfo`, the freedesktop.org Trash
//! Specification 1.0), read by `atomos-files-model` for every entry of the
//! trash the Trash view lists -- files any program, or anybody with a
//! removable disk, may have put there. What is checked, and nothing more:
//!
//! - the bytes, where they are UTF-8, are read into an information file or
//!   refused with an error, never a panic, and the error says itself;
//! - an information file read is written again and reads back the same:
//!   its path is never empty and holds no nought, and its date is to the
//!   second.

use atomos_files_model::trash::Info;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    match Info::read(input) {
        Ok(info) => {
            let path = info.path.as_os_str().as_encoded_bytes();
            assert_ne!(path, b"", "a path is never empty");
            assert!(!path.contains(&0), "a path holds no nought");
            assert_eq!(
                info.deleted.subsec_nanosecond(),
                0,
                "a date is to the second"
            );
            let written = info.text().expect("a path and a date are written");
            assert_eq!(
                Info::read(&written).ok(),
                Some(info),
                "what is written reads back"
            );
        }
        Err(error) => assert_ne!(error.to_string(), "", "an error says itself"),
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
        eprintln!("read_trash_info: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
