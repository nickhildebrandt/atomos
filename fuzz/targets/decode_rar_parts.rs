// SPDX-License-Identifier: Apache-2.0

//! The small parts of RAR's decoders, each alone (§7: every parser
//! boundary): a RAR 4 standard filter run on its block, RAR 4's filter
//! code read, a RAR 4 prefix code built and read from, a RAR 5 decoding
//! table built, and a RAR 4 name decoded. Byte 0 chooses the part, bytes 1
//! to 15 its parameters, the rest is its input. Each answers, never
//! panics, and stops.
//!
//! Checksums: the check byte of a RAR 4 filter program, the XOR of its
//! other bytes.

use atomos_archive_read::rar::harness;

fn exercise(data: &[u8]) {
    let Some((head, rest)) = data.split_first_chunk::<16>() else {
        return;
    };
    let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let lengths = |modulus: u8| {
        let count = (usize::from(head[1]) % 64).min(rest.len());
        let (lengths, bits) = rest.split_at(count);
        (
            lengths
                .iter()
                .map(|byte| byte % modulus)
                .collect::<Vec<u8>>(),
            bits,
        )
    };
    match head[0] % 6 {
        0 => {
            let _ = harness::rar4_filter(
                head[1],
                rest,
                [word(4) % 300, word(8) % 4],
                word(12) % 0x3_d000,
                u64::from(word(1)),
            );
        }
        1 => {
            let _ = harness::rar4_filter_code(rest, head[1], u64::from(word(4)));
        }
        2 => {
            let (lengths, bits) = lengths(16);
            let symbols = harness::rar4_prefix_code(&lengths, bits);
            assert!(
                symbols as usize <= bits.len() * 8,
                "a symbol takes a bit at least"
            );
        }
        3 => {
            let lengths: Vec<u8> = rest.iter().map(|byte| byte & 15).collect();
            let _ = harness::rar5_table(&lengths);
        }
        4 => {
            let name = harness::rar4_name(rest, head[1] & 1 != 0);
            assert!(
                name.chars().count() <= rest.len() * 2,
                "a name no longer than its bytes allow"
            );
        }
        _ => {
            let (lengths, bits) = lengths(16);
            let _ = harness::rar4_prefix_code(&lengths, bits);
            let _ = harness::rar5_table(&lengths);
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
        eprintln!("decode_rar_parts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
