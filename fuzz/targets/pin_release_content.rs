// SPDX-License-Identifier: Apache-2.0

//! A release's archive read for its content, as a branch's commit is
//! pinned by it (§7: every parser boundary): gzip or xz, the tar under it,
//! and each member's path, kind and bytes, for git's tree and atomos's
//! canonical SHA-256 (`atomos_engine::content`). The archive comes from a
//! forge's or a mirror's snapshot, made on demand.
//!
//! The reader answers or refuses, never panics, and stops; it names the same
//! content each time. A seed is a small snapshot as a forge writes one.

fn exercise(data: &[u8]) {
    let first = atomos_engine::content::content(data);
    let again = atomos_engine::content::content(data);
    assert_eq!(
        first.as_ref().ok(),
        again.as_ref().ok(),
        "the same content each time"
    );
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
        eprintln!("pin_release_content: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
