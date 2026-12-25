// SPDX-License-Identifier: Apache-2.0

//! The compositor's frame records as `atomos-compositor-interface` reads
//! them for the fluidity harness (§7: every parser boundary; decision
//! 0225): one JSON object a line, as the compositor's debug Varlink
//! interface serves its ring of frames.
//!
//! What reads is written again, a line a record, and reads back as itself.

use atomos_compositor_interface::frame_record::read;

/// One run: read the input as records.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(records) = read(text) else {
        return;
    };
    let written: String = records.iter().map(|record| record.json() + "\n").collect();
    assert_eq!(read(&written).ok().as_ref(), Some(&records));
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
        eprintln!("read_frame_records: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
