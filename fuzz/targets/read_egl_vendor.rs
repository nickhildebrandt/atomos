// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-327. Technique: property. Oracle: invariant.
//!
//! An EGL vendor's manifest as `atomos_plugin_registries::egl::read` reads
//! it, as libglvnd 1.7.1 reads a file of `egl_vendor.d` -- the library the
//! build draws a slot for (roadmap M15.63). Whatever the bytes hold, the
//! reading ends in the vendor's library or in a refusal, never in a panic,
//! and never in a vendor without a library.

/// One run: the input read as an EGL vendor's manifest.
fn exercise(data: &[u8]) {
    match atomos_plugin_registries::egl::read(data) {
        Ok(vendor) => assert!(!vendor.library.is_empty()),
        Err(error) => {
            let _ = error.to_string();
        }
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
        eprintln!("read_egl_vendor: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
