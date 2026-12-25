// SPDX-License-Identifier: GPL-3.0-or-later

//! The Sound Recorder's waveform cache, read by `atomos-sound-recorder-model`
//! from the person's cache directory, where anything may have written it
//! (§7: every parser boundary). The reading ends in a cache or a refusal,
//! never in a panic or an allocation beyond the format's bound; a cache read
//! is written back byte for byte, and its peaks are each within 0 to 1.
//!
//! Checksums: none.

use atomos_sound_recorder_model::peaks;

/// One run: the bytes read, and a cache read written back and its peaks
/// held to their range and bound.
fn exercise(data: &[u8]) {
    if let Ok(cache) = peaks::read(data) {
        assert_eq!(cache.bytes(), data, "a cache read is written back whole");
        let read = cache.peaks();
        assert!(read.len() <= peaks::LONGEST);
        assert!(read.iter().all(|peak| (0.0..=1.0).contains(peak)));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_waveform: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
