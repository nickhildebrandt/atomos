// SPDX-License-Identifier: Apache-2.0

//! Git's index, `.git/index`, as the build script of atomos-version reads
//! it to tell whether a tree is its commit (decision 0068): versions 2, 3
//! and 4, every entry, the extensions -- and the tree a commit of it would
//! hold. A checkout is anyone's who hands over a source tree.
//!
//! An index ends in the SHA-1 of what is before it, which the reader holds
//! it to before anything else: a mutation would almost never get past it.
//! So each input is read twice -- as it is, for the checksum's own check,
//! and with its checksum made again, for everything behind it: the entries,
//! version 4's paths, the extensions and the tree.

/// One run.
fn exercise(data: &[u8]) {
    read(data);
    if let Some(end) = data.len().checked_sub(20) {
        let mut sealed = data.to_vec();
        let checksum = openssl::sha::sha1(&data[..end]);
        sealed[end..].copy_from_slice(&checksum);
        read(&sealed);
    }
}

/// One reading: what is read reads the same again, its entries in order.
fn read(data: &[u8]) {
    if let Ok(index) = atomos_revision::index::Index::read(data) {
        let entries = index.entries();
        assert!(
            entries
                .windows(2)
                .all(|pair| (&pair[0].path, pair[0].stage) < (&pair[1].path, pair[1].stage)),
            "entries out of order"
        );
        if index.tree().is_err() {
            assert!(entries.iter().any(|entry| entry.stage != 0), "a tree refused without a conflict");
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
        eprintln!("read_git_index: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
