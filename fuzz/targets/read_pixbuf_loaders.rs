// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-328. Technique: property. Oracle: invariant.
//!
//! gdk-pixbuf's cache of loaders as `atomos_plugin_registries::pixbuf::read`
//! reads it, as gdk-pixbuf 2.44.8 reads `loaders.cache` -- each MIME type's
//! slot the build makes the loader's package a member of (roadmap M15.63).
//! Whatever the bytes hold, the reading ends in the loaders or in a refusal
//! at a line of the text, never in a panic: each loader with its module
//! and its name.

/// One run: the input read as gdk-pixbuf's cache of loaders.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split_inclusive('\n').count().max(1);
    match atomos_plugin_registries::pixbuf::read(text) {
        Ok(loaders) => {
            for loader in &loaders {
                assert!(!loader.module.is_empty());
                assert!(!loader.name.is_empty());
            }
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= lines + 1);
            let _ = error.to_string();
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
        eprintln!("read_pixbuf_loaders: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
