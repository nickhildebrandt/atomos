// SPDX-License-Identifier: Apache-2.0

//! A zip archive, read entry by entry (§7: every parser boundary; Q-168).
//! A runtime's release is a zip fetched from the internet -- Bun's -- and,
//! whatever it holds, reading it ends in its entries or in a refusal, never
//! in a panic, and never in more memory than its sizes are bounded to.

use atomos_engine::zip::entries;

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        let _ = entries(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_zip: could not read the input from stdin");
        std::process::exit(3);
    }
    let _ = entries(&data);
}
