// SPDX-License-Identifier: Apache-2.0

//! What the journal's shipper reads from its own files as it starts
//! (roadmap M7.5): its settings, which the build wrote, and its cursor, which
//! it kept itself on a disk that may have been damaged meanwhile. Each read
//! back from what it writes is what it read.

use atomos_node::journal::cursor::Cursor;
use atomos_node::settings::Settings;

/// One run: the bytes as text, read as each file.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    match Settings::read(data) {
        Ok(settings) => {
            let written = settings.written().expect("settings read are written");
            assert_eq!(Settings::read(written.as_bytes()), Ok(settings.clone()));
            let _ = settings.logs();
        }
        Err(malformed) => {
            let _ = malformed.to_string();
        }
    }
    match Cursor::read(&text) {
        Ok(cursor) => {
            assert_eq!(Cursor::read(&cursor.written()).ok(), Some(cursor));
        }
        Err(malformed) => {
            let _ = malformed.to_string();
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_shipper_state: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
