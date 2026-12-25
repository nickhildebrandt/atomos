// SPDX-License-Identifier: Apache-2.0

//! A suite's release file, once its signature has been checked (decision
//! 0024), as the build reads the date of a suite and the hashes of the
//! indices it lists (§7: every parser boundary): one paragraph, its `Date`
//! and `Valid-Until`, and each line of its `SHA256`.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! release file as Debian writes one, shortened, and one cut short.
//!
//! Checksums: none.

use atomos_debian::release;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(release) = release::read(text) else {
        return;
    };
    for listed in &release.sha256 {
        assert!(
            release.listed(listed.path).is_some(),
            "a file listed that is not found by its path"
        );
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
        eprintln!("read_release_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
