// SPDX-License-Identifier: MIT OR Apache-2.0

//! The tables measured against the bitwise loop the crate replaced: 64 MiB
//! of bytes, as a PNG's image data or a disk's partition entries would
//! be checked. Run by hand, in release:
//!
//! `cargo test --release -p atomos-checksum --test measurement -- --ignored --nocapture`

mod common;

use std::time::Instant;

use atomos_checksum::IEEE;

use common::bitwise;

#[test]
#[ignore = "a measurement: run it with --ignored when the tables or their loop change"]
fn the_tables_are_timed_against_the_bitwise_loop() {
    let bytes: Vec<u8> = (0..64_u32 << 20)
        .map(|place| place.wrapping_mul(2_654_435_761).to_le_bytes()[3])
        .collect();
    let started = Instant::now();
    let by_tables = IEEE.checksum(&bytes);
    let tables = started.elapsed();
    let started = Instant::now();
    // The bitwise CRC-32 the GPT writer and the PNG reader had each written.
    let looped = !bitwise(0xEDB8_8320, !0, &bytes);
    let loop_time = started.elapsed();
    assert_eq!(by_tables, looped);
    let rate = |seconds: f64| 64.0 / seconds;
    println!(
        "| 64 MiB | tables {:.1} ms ({:.0} MiB/s) | bitwise {:.1} ms ({:.0} MiB/s) |",
        tables.as_secs_f64() * 1e3,
        rate(tables.as_secs_f64()),
        loop_time.as_secs_f64() * 1e3,
        rate(loop_time.as_secs_f64()),
    );
}
