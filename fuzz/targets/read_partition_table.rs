// SPDX-License-Identifier: Apache-2.0

//! What `atomos install --beside` reads of a disk that holds another system
//! (§7: every parser boundary; decision 0061): the front of its GUID
//! partition table, its partitions, its backup held to it, and the table
//! with the slots added. Whatever another system's tool wrote there, each
//! reading ends in a table or an error, never in a panic -- read in sectors
//! of 512 bytes and of 4096 alike.
//!
//! Checksums: the CRC32 of the GPT header, over its 92 bytes with its own
//! field nought, and the CRC32 of its entry array.

use atomos_image::gpt::{self, Kind, Partition};
use atomos_image::sector;

/// One run: the bytes as the front of a disk and its end, read in each
/// sector size a disk is laid out in (decision 0133) -- the same bytes a
/// table of 512-byte sectors in one reading, of 4096 in the other.
fn exercise(data: &[u8]) {
    for size in sector::Size::ALL {
        let Ok(found) = gpt::read(data, size) else {
            continue;
        };
        let one = usize::try_from(size.bytes()).unwrap_or(usize::MAX);
        let _ = found.held();
        let _ = found.backed_by(data.get(one..).unwrap_or_default());
        let _ = found.with(&[Partition {
            kind: Kind::Root,
            guid: found.guid(),
            first: 2048,
            sectors: 2048,
            name: "atomos".to_owned(),
        }]);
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
        eprintln!("read_partition_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
