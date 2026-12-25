// SPDX-License-Identifier: Apache-2.0

//! A step's result as the cache keeps it: atomos's own layer format, read back
//! from a disk (§7: every parser boundary). A damaged entry is caught by the
//! hash noted beside it before it gets here; this is what happens if one is
//! not, and it must be a refusal rather than a crash or a path outside the
//! image.
//!
//! Checksums: none.

use atomos_modulekit::rootfs::Rootfs;

/// One run: put the layer into an empty image.
fn exercise(data: &[u8]) {
    let mut image = Rootfs::new();
    let _ = atomos_engine::layer::apply(&mut image, data);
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
        eprintln!("apply_layer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
