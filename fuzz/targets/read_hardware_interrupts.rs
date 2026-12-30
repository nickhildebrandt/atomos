// SPDX-License-Identifier: Apache-2.0

//! `/proc/interrupts` as the hardware harness reads it (§7: every parser
//! boundary; decision 0263): the processors' header, and each source's
//! counts summed without overflow.
//!
//! What reads names at least one processor, its total is every source's
//! count together, saturated, and each description is its words with one
//! space between each.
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
        .fold(0_u64, |total, source| total.saturating_add(source.count));
    assert_eq!(read.total(), sum);
    for source in &read.sources {
        assert_eq!(
            source.description,
            source
                .description
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
