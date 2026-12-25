// SPDX-License-Identifier: Apache-2.0

//! A log's tiles as a reader fetches them (decision 0307, §7: every parser
//! boundary): a path as tlog-tiles names a tile, a tile's bytes as hashes,
//! and an entry bundle's bytes as entries -- from whoever serves the log,
//! or a store anything may have written. Whatever they are, each reader
//! refuses them or reads them -- never a crash -- and what it read,
//! written again, is the very input: a path names one tile one way, a
//! tile's hashes are its bytes, and a bundle's entries behind their
//! lengths are its bytes.
//!
//! Checksums: none.

use atomos_ledger::{
    bundle,
    tile::{self, Tile},
};

/// One run: read the input as a tile's path, a tile and a bundle.
fn exercise(data: &[u8]) {
    if let Ok(path) = std::str::from_utf8(data)
        && let Ok(read) = path.parse::<Tile>()
    {
        assert_eq!(read.path(), path);
        assert!((1..=256).contains(&read.width));
    }
    if let Ok(hashes) = tile::read(data) {
        assert_eq!(hashes.as_flattened(), data);
    }
    if let Ok(entries) = bundle::read(data) {
        let mut written = Vec::new();
        assert!(bundle::write(&mut written, &entries).is_ok());
        assert_eq!(written, data);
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
        eprintln!("read_ledger_tile: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
