// SPDX-License-Identifier: Apache-2.0

//! RAR 5's decoder alone on a raw compressed stream, past every header's
//! CRC (§7: every parser boundary): its Huffman tables, LZSS and filters,
//! and a solid stream's further entries decoded from the same bytes. Bytes
//! 0 to 3 are the stated size, up to 16 MiB; byte 4 the dictionary, 128 KiB
//! to 4 MiB; byte 5 how many more entries the solid stream holds. It
//! decodes or refuses, never panics, stops, and writes no more than the
//! sizes it was told.
//!
//! Checksums: the check byte of each compressed block's header, 0x5a XOR
//! its flags and its size's bytes. The CRC32 an entry's header stores of
//! its data is not held here: the harness hands the decoder no header.

use atomos_archive_read::rar::harness;

fn exercise(data: &[u8]) {
    let Some((head, packed)) = data.split_first_chunk::<6>() else {
        return;
    };
    let size = u64::from(u32::from_le_bytes([head[0], head[1], head[2], head[3]]) & 0x00ff_ffff);
    let window = 0x2_0000u64 << (head[4] % 6);
    let more = u32::from(head[5] % 3);
    if let Ok(written) = harness::decode_rar5(packed, size, window, more) {
        assert_eq!(
            written,
            size * u64::from(more + 1),
            "each entry is its stated size"
        );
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
        eprintln!("decode_rar5: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
