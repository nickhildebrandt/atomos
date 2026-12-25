// SPDX-License-Identifier: Apache-2.0

//! The list of what `cargo xtask bless` wrote, as `bless --verify` reads it
//! where the files arrived (decision 0252): whoever brought it wrote it.
//! Whatever it is, it is read or refused, and a path read is one of the
//! tree's -- never absolute, never above the root.
//!
//! Checksums: none.

use atomos_ci::bless::read;

/// One run: the input read.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(entries) = read(&text) {
        for (path, _) in entries {
            assert!(
                !path.starts_with('/') && !path.split('/').any(|part| part == ".."),
                "a path out of the tree: {path:?}"
            );
        }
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
        eprintln!("read_bless_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
