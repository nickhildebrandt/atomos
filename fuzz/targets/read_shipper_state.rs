// SPDX-License-Identifier: Apache-2.0

//! What the journal's shipper reads from its own files as it starts
//! (roadmap M7.5): its settings, which the build wrote, and its cursor, which
//! it kept itself on a disk that may have been damaged meanwhile. Each read
//! back from what it writes is what it read.
//!
//! Checksums: none.

use atomos_journal::directory::cursor::Cursor;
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
