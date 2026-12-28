// SPDX-License-Identifier: Apache-2.0

//! The test daemon's record of what a start wrote beside the image, as
//! `atomos-testd` reads it for `writes-declared` (docs/boot/testd.md,
//! STD-STRUCT-27): a line an entry of the root's writable layer -- its
//! path escaped as the test world's fields are, how far into the start it
//! came, and for an empty directory its kind. Written by the daemon as it
//! starts, on `/run`, from paths any program the start ran could name;
//! read as a crash may leave it cut short.
//!
//! What reads is written back as the very text, and reads back as itself.
//!
//! Checksums: none.

use atomos_testd::start_written;

/// One run: the input read as the record's text.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(entries) = start_written::read(text) else {
        return;
    };
    let written = start_written::written(&entries);
    assert_eq!(written, text);
    assert_eq!(start_written::read(&written), Ok(entries));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
