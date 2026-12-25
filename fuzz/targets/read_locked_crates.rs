// SPDX-License-Identifier: Apache-2.0

//! The workspace's `Cargo.lock`, as the build of the image programs reads
//! it for the crates it fetches (§7: every parser boundary): every line one
//! cargo writes, and every package from crates.io, by name, version and
//! checksum.
//!
//! The reader answers or refuses, never panics, and stops; every crate it
//! answers has a name and a version that make one folder and one address --
//! no separator, no `..` -- and a checksum of sixty-four digits. A seed is
//! this workspace's own lock file, cut short, and one with a crate from a
//! git repository.
//!
//! Checksums: none.

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(crates) = atomos_engine::programs::vendored::read(text) else {
        return;
    };
    for locked in crates {
        let folder = locked.folder();
        assert!(
            !folder.contains('/') && !locked.name.contains("..") && !locked.version.contains('/'),
            "a crate whose folder or address leaves its place"
        );
        assert!(locked.checksum.len() == 64, "a checksum that is none");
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
        eprintln!("read_locked_crates: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
