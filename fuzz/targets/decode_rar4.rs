// SPDX-License-Identifier: Apache-2.0

//! RAR 4's decoder alone on a raw compressed stream, past every header's
//! CRC (§7: every parser boundary): LZSS with its Huffman tables, PPMd
//! blocks and the standard filters, as an entry's data feeds them. The
//! first four bytes are the stated size, up to a mebibyte. It decodes or
//! refuses, never panics, stops, and writes no more than the size it was
//! told.
//!
//! Checksums: the check byte of each filter program the stream defines, the
//! XOR of its other bytes. The CRC32 an entry's header stores of its data
//! is not held here: the harness hands the decoder no header.

use atomos_archive_read::rar::harness;

fn exercise(data: &[u8]) {
    let Some((size, packed)) = data.split_first_chunk::<4>() else {
        return;
    };
    let size = u64::from(u32::from_le_bytes(*size) & 0x000f_ffff);
    if let Ok(written) = harness::decode_rar4(packed, size, 16 << 20) {
        assert_eq!(written, size, "a stream decoded is its stated size");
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
        eprintln!("decode_rar4: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
