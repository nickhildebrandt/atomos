// SPDX-License-Identifier: GPL-3.0-or-later

//! A style the Image Viewer imports, read by `atomos-image-viewer-model`
//! from a file the person chose, which anyone may have written (§7: every
//! parser boundary). The reading ends in a style or a refusal, never in a
//! panic; a style read checks, and written again it reads back the same.
//!
//! Checksums: none.

use atomos_image_viewer_model::style;

/// One run: the bytes read, and a style read checked and written back.
fn exercise(data: &[u8]) {
    if let Ok(read) = style::read(data) {
        assert_eq!(read.check(), Ok(()), "a style read checks");
        assert_eq!(
            style::read(&read.bytes()).as_ref(),
            Ok(&read),
            "a style written back reads the same"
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
        eprintln!("read_image_viewer_style: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
