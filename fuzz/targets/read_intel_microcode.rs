// SPDX-License-Identifier: Apache-2.0

//! Intel's microcode updates, as `atomos-kernel-firmware` reads a file of
//! them the way the kernel's early loader does (roadmap M8.45): a file of
//! Intel's release the build fetches, whose updates it holds to the
//! kernel's table of the oldest acceptable microcode (CONTRIBUTING.md 7:
//! every parser boundary). What is checked, and nothing more:
//!
//! - any bytes are read or refused without a panic, and the same each
//!   time;
//! - a file read holds at least one update;
//! - a signature of the standard type whose family, model and stepping
//!   are the kernel's serves its processor on the first platform as its
//!   mask says; no signature serves a platform beyond the eight.
//!
//! Its seeds are updates written by hand in the layout of Intel's SDM:
//! one alone, one with an extended signature table, two after each other,
//! and one of no platform mask, which serves every platform -- where the
//! target found a ninth served before the reader bounded the platform id.
//!
//! Each run is made twice: on the bytes as they are, which fuzzes the
//! checks of the checksums themselves, and on the bytes with every
//! update's checksums made to hold, which reaches what a mutated update
//! would otherwise never pass. The sums are this harness's own, never the
//! product's.
//!
//! Checksums: each update's checksum over its header and data, each of its
//! extended signatures' and its extended table's, which the kernel's
//! loader checks, recomputed by `summed`.

use atomos_kernel_firmware::microcode::{self, PLATFORMS, Processor};

/// A little-endian word of `bytes` at `at`, where it has one.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The word of `bytes` at `at` set to `value`.
fn set(bytes: &mut [u8], at: usize, value: u32) {
    if let Some(place) = bytes.get_mut(at..at + 4) {
        place.copy_from_slice(&value.to_le_bytes());
    }
}

/// The sum of the words of `bytes` from `from`, `count` of them.
fn sum(bytes: &[u8], from: usize, count: usize) -> u32 {
    (0..count).fold(0_u32, |sum, index| {
        sum.wrapping_add(word(bytes, from + index * 4).unwrap_or_default())
    })
}

/// `data` with every update's checksums made to hold, as far as its
/// sizes, read as the kernel reads them, stay within it: the checksum over
/// its header and data, then each extended signature's, then the extended
/// table's over it.
fn summed(data: &[u8]) -> Vec<u8> {
    let mut bytes = data.to_vec();
    let mut at = 0_usize;
    while let (Some(data_field), Some(total_field)) = (word(&bytes, at + 28), word(&bytes, at + 32))
    {
        let (data, total) = if data_field == 0 {
            (2000, 2048)
        } else {
            (data_field as usize, total_field as usize)
        };
        let Some(end) = at
            .checked_add(total)
            .filter(|end| *end <= bytes.len() && data + 48 <= total)
        else {
            break;
        };
        set(&mut bytes, at + 16, 0);
        let checksum = 0_u32.wrapping_sub(sum(&bytes, at, (48 + data) / 4));
        set(&mut bytes, at + 16, checksum);
        let table = at + 48 + data;
        let count = word(&bytes, table).unwrap_or_default() as usize;
        if total - 48 - data == 20 + count.saturating_mul(12) {
            let own = [at + 12, at + 24, at + 16]
                .iter()
                .fold(0_u32, |own, place| {
                    own.wrapping_add(word(&bytes, *place).unwrap_or_default())
                });
            for index in 0..count {
                let signature = table + 20 + index * 12;
                let theirs = word(&bytes, signature)
                    .unwrap_or_default()
                    .wrapping_add(word(&bytes, signature + 4).unwrap_or_default());
                set(&mut bytes, signature + 8, own.wrapping_sub(theirs));
            }
            set(&mut bytes, table + 4, 0);
            let checksum = 0_u32.wrapping_sub(sum(&bytes, table, 5 + count * 3));
            set(&mut bytes, table + 4, checksum);
        }
        at = end;
    }
    bytes
}

/// One run, on the bytes as they are and with their checksums made to
/// hold.
fn exercise(data: &[u8]) {
    read(data);
    read(&summed(data));
}

/// One reading of `data`.
fn read(data: &[u8]) {
    let first = microcode::read(data);
    assert_eq!(
        first,
        microcode::read(data),
        "read, or refused, the same each time"
    );
    let Ok(updates) = first else {
        return;
    };
    assert!(!updates.is_empty(), "a file read holds an update");
    for signature in updates.iter().flat_map(|update| &update.signatures) {
        let processor = Processor::of(signature.cpuid);
        // A signature of the standard type whose family, model and
        // stepping are the kernel's is its processor's.
        if signature.cpuid & 0xf000_3000 == 0 && processor.cpuid() == Some(signature.cpuid) {
            let first = signature.platforms == 0 || signature.platforms & 1 != 0;
            assert_eq!(signature.serves(processor, 0), first, "{processor}");
        }
        assert!(!signature.serves(processor, PLATFORMS), "no ninth platform");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
