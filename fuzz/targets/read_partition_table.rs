// SPDX-License-Identifier: Apache-2.0

//! What `atomos install --beside` reads of a disk that holds another system
//! (§7: every parser boundary; decision 0061): the front of its GUID
//! partition table, its partitions, its backup held to it, and the table
//! with the slots added. Whatever another system's tool wrote there, each
//! reading ends in a table or an error, never in a panic.

use atomos_image::gpt::{self, Kind, Partition};

/// One run: the bytes as a disk's first 34 sectors and its last 33.
fn exercise(data: &[u8]) {
    let Ok(found) = gpt::read(data) else {
        return;
    };
    let _ = found.held();
    let _ = found.backed_by(data.get(512..).unwrap_or_default());
    let _ = found.with(&[Partition {
        kind: Kind::Root,
        guid: found.guid(),
        first: 2048,
        sectors: 2048,
        name: "atomos".to_owned(),
    }]);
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
        eprintln!("read_partition_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
