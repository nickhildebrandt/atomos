// SPDX-License-Identifier: Apache-2.0

//! A result's identifier as the shell hands it back to the central search
//! (§7: every parser boundary): any text read as the path of a file
//! beneath the home or refused -- never a panic -- and a path read is the
//! one the provider writes as that very identifier.
//!
//! Checksums: none.

/// One run: the identifier read, and the path read written again.
fn exercise(data: &[u8]) {
    use atomos_search::provider;
    let Ok(id) = std::str::from_utf8(data) else {
        return;
    };
    let home = std::path::Path::new("/home/a person");
    if let Ok(path) = provider::read(home, id) {
        assert_eq!(provider::identifier(home, &path), id);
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
        eprintln!("read_result_id: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
