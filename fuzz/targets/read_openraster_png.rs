// SPDX-License-Identifier: Apache-2.0

//! A layer's PNG framing, read by `atomos-openraster` before any picture of
//! a project file is decoded (§7: every parser boundary): its signature,
//! its chunks and their CRC-32s, its header, its palette and the order of
//! its chunks. The reading ends in a header or a refusal, never in a panic;
//! a header read says a picture of at least a pixel whose decoding costs
//! what its sides say.
//!
//! Checksums: the CRC32 of each PNG chunk's type and data.

use atomos_openraster::png;

/// One run: the bytes read, and a header read checked.
fn exercise(data: &[u8]) {
    if let Ok(header) = png::read(data) {
        assert!(header.width > 0 && header.height > 0, "a picture of a pixel at least");
        assert!(
            header.decoded_bytes() >= u64::from(header.width) * u64::from(header.height) * 4,
            "four samples a pixel at least"
        );
    }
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
        eprintln!("read_openraster_png: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
