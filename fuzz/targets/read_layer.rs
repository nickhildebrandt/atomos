// SPDX-License-Identifier: Apache-2.0

//! One layer of a base image: a gzip stream holding a tar, from a registry
//! (§7: every parser boundary).
//!
//! Read and then folded, because folding is where whiteouts take paths away and
//! a layer that names something strange would first do harm.
//!
//! Sometimes as two layers, because what a layer does to the ones below it --
//! a whiteout reaching down, a hard link kept when its file is replaced -- only
//! happens between two. An input that starts as gzip does is one layer, as
//! every seed is; any other starts with how long the first of two is.
//!
//! Checksums: the CRC32 and the length that end each gzip member, and the
//! checksum of every tar header.

use atomos_oci::layer;

/// One run: read the layers out of what one image may unpack to, and fold
/// them.
fn exercise(data: &[u8]) {
    let layers: Vec<&[u8]> = match data {
        [0x1f, 0x8b, ..] => vec![data],
        [low, high, rest @ ..] => {
            let first = usize::from(u16::from_le_bytes([*low, *high])).min(rest.len());
            let (first, second) = rest.split_at(first);
            vec![first, second]
        }
        _ => return,
    };
    let mut allowance = layer::Allowance::whole();
    let mut read = Vec::with_capacity(layers.len());
    for compressed in layers {
        let Ok(entries) = layer::read(compressed, &mut allowance) else {
            return;
        };
        read.push(entries);
    }
    let _ = layer::flatten(read);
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
        eprintln!("read_layer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
