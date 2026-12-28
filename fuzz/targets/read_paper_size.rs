// SPDX-License-Identifier: Apache-2.0

//! A medium's self-describing name, PWG 5101.1 section 5, read to the size
//! it says (§7: every parser boundary): a printer names its media so over
//! IPP, and the print service reads their sizes by atomos's one reader of
//! such names. The reading ends in a positive width and height in
//! hundredths of a millimetre, or in none.
//!
//! Checksums: none.

use atomos_quantity_notation::paper;

/// One run: the bytes as a medium's name.
fn exercise(data: &[u8]) {
    let Ok(name) = std::str::from_utf8(data) else {
        return;
    };
    if let Some((width, height)) = paper::read(name) {
        assert!(width > 0 && height > 0, "a size read is positive");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
