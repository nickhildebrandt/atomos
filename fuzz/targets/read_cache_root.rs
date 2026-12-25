// SPDX-License-Identifier: Apache-2.0

//! A root of atomos's cache as a collection reads it: the line that says
//! what it is anchored at -- a record's path in hexadecimal, the SHA-256 of
//! its bytes and where the file was seen, or a name -- the line that says
//! whose it is, and the entries it reaches, one a line; and the
//! same lines as a step's references, which the engine keeps beside a
//! step's result. Written by atomos, read from a directory anybody who can
//! write the cache can write to.
//!
//! Checksums: none.

use atomos_cache::{roots, usage};

/// One run: the bytes as a root, and as a list of references.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(root) = roots::read(text) {
        // What reads is what is written, and reads back as itself.
        let written = root.written();
        assert_eq!(roots::read(&written).ok().as_ref(), Some(&root));
    }
    if let Ok(references) = usage::read(text) {
        assert_eq!(usage::written(&references), text);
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
        eprintln!("read_cache_root: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
