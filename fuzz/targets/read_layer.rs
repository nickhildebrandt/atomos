// SPDX-License-Identifier: Apache-2.0

//! One layer of a base image: a gzip stream holding a tar, from a registry
//! (§7: every parser boundary).
//!
//! Read and then folded, because folding is where whiteouts take paths away and
//! a layer that names something strange would first do harm.

use atomos_oci::layer;

/// One run: read the layer, and fold it as the only one.
fn exercise(data: &[u8]) {
    if let Ok(entries) = layer::read(data) {
        let _ = layer::flatten(vec![entries]);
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
        eprintln!("read_layer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
