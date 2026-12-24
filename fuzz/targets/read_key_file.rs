// SPDX-License-Identifier: Apache-2.0

//! What the test daemon reads of a desktop session's machine to say what a
//! page opens in (§7: every parser boundary): a key file, a desktop entry or
//! a `mimeapps.list`, as GLib's `GKeyFile` reads one for GIO. Any package's
//! file may be one; the reading ends in a key file or in an error, and
//! whatever it reads answers a value and a list.
//!
//! Checksums: none.

use atomos_testd::keyfile;

/// One run: the bytes as a file's contents, which GLib reads as UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(file) = keyfile::read(text) {
        let _ = file.value("Desktop Entry", "Exec");
        let _ = file.list("Default Applications", "text/html");
        let _ = file.keys("Added Associations");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
