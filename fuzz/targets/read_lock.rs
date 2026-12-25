// SPDX-License-Identifier: Apache-2.0

//! The project's lock list, `atomos.project.lock`, as every build reads it
//! (§7: every parser boundary): the archive's state, each release file and
//! the indexes it names, each download pinned -- name, address, SHA-256,
//! size -- with the images whose steps download it, and each package pinned
//! -- name, version, architecture, SHA-256, size, address -- with the images
//! that install it, and each declared account's id by image and name.
//!
//! The reader answers or refuses, never panics, and stops; what it answers
//! is written back as the very text it read, since a lock list is read only
//! as atomos writes it, and what that says of itself is nothing changed. A
//! seed is a lock list of two machines, the same with two downloads, one of
//! no packages, and one whose state its release files do not make.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(lock) = atomos_engine::lock::read(text) else {
        return;
    };
    assert!(
        lock.text() == text,
        "a lock list read that is not written back as it was"
    );
    assert!(
        lock.changes(&lock).is_empty(),
        "a lock list that changed against itself"
    );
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
        eprintln!("read_lock: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
