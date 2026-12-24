// SPDX-License-Identifier: Apache-2.0

//! A plane's `IN_FORMATS` blob, as atomos-syscall's `drm::FormatModifiers`
//! reads it for the compositor's scanout and the hardware harness's
//! `capture kms` (§7: every parser boundary, decision 0157): a header of
//! six `__u32`s, the formats it places, and the modifier entries, each a
//! bitmask of 64 formats from an offset. What is checked: it reads or
//! refuses, never panics; every format of the list is read once, in the
//! list's order, and no more formats than the blob has room for; no
//! modifier is read twice for one format.
//!
//! Checksums: none.

use atomos_syscall::drm::FormatModifiers;

/// The header's size: six `__u32`s.
const HEADER: usize = 24;

const _: () = assert!(usize::BITS >= u32::BITS, "a __u32 is a usize whole");

/// One run.
fn exercise(data: &[u8]) {
    let Ok(read) = FormatModifiers::read(data) else {
        return;
    };
    let word = |at: usize| u32::from_ne_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    assert!(data.len() >= HEADER, "a blob shorter than its header read");
    // The list as the header places it, every format read once, in order.
    // A `__u32` is a `usize` whole: the assertion above holds that at
    // compile time.
    let (count, offset) = (word(8) as usize, word(12) as usize);
    let listed: Vec<u32> = (0..count).map(|index| word(offset + index * 4)).collect();
    let formats: Vec<u32> = read.formats().iter().map(|(format, _)| *format).collect();
    assert_eq!(formats, listed, "the formats are not the list's");
    for (format, modifiers) in read.formats() {
        for (index, modifier) in modifiers.iter().enumerate() {
            assert!(
                !modifiers[..index].contains(modifier),
                "modifier {modifier:#x} twice for {format:#x}"
            );
        }
    }
    if let Some((format, modifiers)) = read.formats().first() {
        assert_eq!(read.modifiers_of(*format), modifiers.as_slice());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
