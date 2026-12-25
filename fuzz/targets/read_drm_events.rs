// SPDX-License-Identifier: Apache-2.0

//! The events a read of a DRM device returns, as atomos-syscall's
//! `drm::Flip` reads them for the compositor's frame clock (§7: every parser
//! boundary, decision 0157): `struct drm_event` headers, each
//! with its type and length, back to back, and a page flip's `struct
//! drm_event_vblank` read for its time, its sequence and its commit's
//! number. No event is read past the bytes, every flip took an
//! event of its own of 32 bytes at the least, and bytes a whole event does
//! not account for are refused.
//!
//! Checksums: none.

use atomos_syscall::drm::Flip;

/// A page flip's event, `struct drm_event_vblank`.
const FLIP: usize = 32;

const _: () = assert!(usize::BITS >= u32::BITS, "a __u32 is a usize whole");

/// One run: the bytes as one read of a DRM device.
fn exercise(data: &[u8]) {
    let Ok(flips) = Flip::read(data) else {
        return;
    };
    assert!(
        flips.len() * FLIP <= data.len(),
        "{} flips read from {} bytes",
        flips.len(),
        data.len()
    );
    // Walked again by the headers alone: the events account for every byte.
    let mut at = 0;
    while at < data.len() {
        let length = u32::from_ne_bytes([data[at + 4], data[at + 5], data[at + 6], data[at + 7]]);
        // A `__u32` is a `usize` whole, as atomos-syscall widens it: the
        // assertion above holds that at compile time.
        at = at.saturating_add(length as usize);
    }
    assert_eq!(at, data.len(), "bytes no event accounts for");
    for flip in &flips {
        // Seconds and microseconds of two `__u32`s, both at most their own
        // range.
        assert!((0..=i64::from(u32::MAX) * 1_000_001).contains(&flip.time_us()));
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
        eprintln!("read_drm_events: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
