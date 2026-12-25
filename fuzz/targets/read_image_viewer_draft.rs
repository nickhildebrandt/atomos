// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer's draft of an edit, read by `atomos-image-viewer-model`
//! from the person's state directory, where anything may have written it
//! (§7: every parser boundary). The reading ends in a draft or a refusal,
//! never in a panic; a draft read is one the model renders, and written
//! again it reads back the same.
//!
//! Checksums: none.

use atomos_image_viewer_model::draft;

/// One run: the bytes read, and a draft read checked and written back.
fn exercise(data: &[u8]) {
    if let Ok(read) = draft::read(data) {
        assert_eq!(read.edit.check(), Ok(()), "a draft read is renderable");
        assert_eq!(
            draft::read(&read.bytes()).as_ref(),
            Ok(&read),
            "a draft written back reads the same"
        );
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
        eprintln!("read_image_viewer_draft: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
