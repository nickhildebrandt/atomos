// SPDX-License-Identifier: Apache-2.0

//! `/proc/interrupts` as the hardware harness reads it (§7: every parser
//! boundary; decision 0263): the processors' header, and each source's
//! counts summed without overflow.
//!
//! What reads names at least one processor, and its total is every
//! source's count together, saturated.
//!
//! Checksums: none.

/// One run: read the input, and hold what reads to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = atomos_hardware_harness::interrupts::read(text) else {
        return;
    };
    assert!(read.processors > 0);
    let sum = read
        .sources
        .iter()
        .fold(0_u64, |total, (_, count)| total.saturating_add(*count));
    assert_eq!(read.total(), sum);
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
        eprintln!("read_hardware_interrupts: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
