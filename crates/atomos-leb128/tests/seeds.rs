// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_leb128`, each written by the
//! crate's own writer and held to what it writes now; `ATOMOS_BLESS=1
//! cargo test -p atomos-leb128 --test seeds` writes them again. Each is a
//! width's byte and a number: nought, the largest of 32 bits, the largest
//! of 64, the least signed number of 33 bits zigzagged -- the width of a
//! scene's step -- and 300 padded with a continuation byte, which only the
//! any form reads. No two are the same bytes: a seed that repeats another
//! reaches no path of its own.

use std::path::Path;

use atomos_leb128::{Form, read_unsigned, write_signed, write_unsigned};

/// `number` written after the byte that names a width of `bits`.
fn seed(bits: u8, number: u64) -> Vec<u8> {
    let mut seed = vec![bits - 1];
    write_unsigned(&mut seed, number);
    seed
}

/// Verifies: REQ-VARINT-1, REQ-VARINT-2. Technique: scenario. Oracle:
/// specification (the writer's own bytes, kept as the corpus).
#[test]
fn the_seeds_are_what_the_writer_writes() {
    let mut signed = vec![33 - 1];
    write_signed(&mut signed, -4_294_967_296);
    let seeds = [
        ("nought", seed(8, 0)),
        ("largest-32", seed(32, u64::from(u32::MAX))),
        ("largest-64", seed(64, u64::MAX)),
        ("signed-least-33", signed),
        ("padded-300", vec![64 - 1, 0xac, 0x82, 0x00]),
    ];
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_leb128");
    for (file, seed) in &seeds {
        let (_, rest) = seed.split_first().expect("a width");
        assert!(read_unsigned(rest, 64, Form::Any).is_ok(), "{file}");
        atomos_testkit::golden::held(directory.join(file), seed);
    }
    for (at, (file, seed)) in seeds.iter().enumerate() {
        for (other, again) in &seeds[at + 1..] {
            assert_ne!(seed, again, "{file} and {other}");
        }
    }
}
